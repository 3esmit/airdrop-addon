use super::cpio;
use anyhow::{Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;

fn binary(value: serde_json::Value) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    plist::to_writer_binary(&mut bytes, &value)?;
    Ok(bytes)
}

pub(super) fn discover() -> Result<Vec<u8>> {
    binary(json!({}))
}

pub(super) fn reply() -> Result<Vec<u8>> {
    binary(json!({
        "ReceiverComputerName": "RustyFiles",
        "ReceiverModelName": "Windows",
        "DeviceSupportFlags": super::FLAGS,
        "StatusCode": 100,
        "IsAirDropable": true
    }))
}

fn new_transfer_id() -> Result<String> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| anyhow::anyhow!("could not generate AirDrop transfer ID"))?;
    // RFC 4122 version 4. The same uppercase UUID goes in the Upload header.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{:032X}", u128::from_be_bytes(bytes));
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

fn valid_transfer_id(id: &str) -> bool {
    id.len() == 36 && id.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => matches!(b, b'0'..=b'9' | b'A'..=b'F'),
    })
}

#[cfg(test)]
pub(super) fn ask(id: &str, name: &str, size: u64) -> Result<(String, Vec<u8>)> {
    ask_items(id, &[super::batch::Item { name: name.to_owned(), directory: false, size: Some(size) }])
}

pub(super) fn ask_items(id: &str, items: &[super::batch::Item]) -> Result<(String, Vec<u8>)> {
    ensure!(id.len() == 12 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "invalid AirDrop sender ID");
    ensure!(!items.is_empty() && items.len() <= super::batch::MAX_ROOTS
        && items.iter().all(|i| cpio::valid_name(&i.name) && i.size.is_some_and(|n| n <= cpio::MAX_FILE)),
        "invalid AirDrop filename or size");
    let transfer_id = new_transfer_id()?;
    let files: Vec<_> = items.iter().map(|item| json!({
        "FileIsDirectory": item.directory,
        "FileName": item.name,
        "FileSize": item.size,
        "FileType": if item.directory { "public.folder" } else { "public.data" },
        "FileBomPath": format!("./{}", item.name),
        "ShouldConvertMediaFormats": false
    })).collect();
    let body = binary(json!({
        "BundleID": "com.rustyfiles.windows",
        "ConvertMediaFormats": false,
        "SenderComputerName": "RustyFiles",
        "SenderID": id,
        "SenderModelName": "Windows",
        "TransferID": {"id": transfer_id},
        "TransferType": {"files": {}},
        "Items": [],
        "Files": files
    }))?;
    Ok((transfer_id, body))
}

fn parse<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    ensure!(data.starts_with(b"bplist00"), "expected an AirDrop binary plist");
    Ok(plist::from_bytes(data)?)
}

fn device_name(name: String) -> Result<String> {
    ensure!(!name.trim().is_empty() && name.encode_utf16().count() <= 255
        && !name.chars().any(cpio::display_control), "invalid AirDrop device name");
    Ok(name)
}

pub(super) fn receiver(data: &[u8]) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Reply {
        receiver_computer_name: String,
    }
    device_name(parse::<Reply>(data)?.receiver_computer_name)
}

pub(super) struct Offer {
    pub device: String,
    pub name: String,
    pub archive_name: String,
    pub transfer_id: Option<String>,
    pub size: Option<u64>,
    pub batch: Option<Vec<super::batch::Item>>,
}

pub(super) fn offer(data: &[u8]) -> Result<Offer> {
    #[derive(Deserialize)]
    struct TransferId {
        id: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase", deny_unknown_fields)]
    enum TransferType {
        Files {},
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Ask {
        sender_computer_name: String,
        #[serde(rename = "TransferID")]
        transfer_id: Option<TransferId>,
        transfer_type: Option<TransferType>,
        #[serde(rename = "Items", default)]
        _items: [String; 0],
        files: Vec<File>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct File {
        file_name: String,
        file_is_directory: bool,
        file_bom_path: String,
        file_size: Option<u64>,
    }
    let Ask { sender_computer_name, transfer_id, transfer_type, mut files, .. } = parse(data)?;
    // Legacy senders omit both transfer fields and may not know the file size.
    ensure!(transfer_id.is_some() == transfer_type.is_some(), "incomplete AirDrop transfer information");
    if let Some(id) = &transfer_id {
        ensure!(valid_transfer_id(&id.id) && files.iter().all(|file| file.file_size.is_some()), "invalid AirDrop transfer ID or missing size");
    }
    ensure!(!files.is_empty() && files.len() <= super::batch::MAX_ROOTS, "invalid number of AirDrop items");
    if files.len() > 1 || files[0].file_is_directory {
        let mut names = std::collections::HashSet::new();
        let mut total: u64 = 0;
        let mut batch = Vec::new();
        for file in files {
            ensure!(cpio::valid_name(&file.file_name) && names.insert(super::batch::folded(&file.file_name)), "invalid batch item name");
            ensure!(file.file_bom_path.strip_prefix("./") == Some(file.file_name.as_str()), "unexpected batch root path");
            total = total.checked_add(file.file_size.unwrap_or(0)).ok_or_else(|| anyhow::anyhow!("AirDrop batch too large"))?;
            ensure!(total <= cpio::MAX_FILE, "AirDrop batch too large");
            batch.push(super::batch::Item { name: file.file_name, directory: file.file_is_directory, size: file.file_size });
        }
        let count = batch.len();
        let name = batch.iter().take(5).map(|item| item.name.as_str()).collect::<Vec<_>>().join("\n");
        let name = if count <= 5 { name } else { format!("{name}\n+{}", count - 5) };
        return Ok(Offer {
            device: device_name(sender_computer_name)?, name, archive_name: String::new(),
            transfer_id: transfer_id.map(|t| t.id), size: None, batch: Some(batch),
        });
    }
    let file = files.pop().unwrap();
    ensure!(!file.file_is_directory && cpio::valid_name(&file.file_name), "expected a single regular file");
    let archive_name = file.file_bom_path.strip_prefix("./").ok_or_else(|| anyhow::anyhow!("invalid AirDrop archive path"))?;
    ensure!(cpio::archive_path(archive_name)?.1 == file.file_name, "unexpected AirDrop archive path");
    ensure!(file.file_size.is_none_or(|size| size <= cpio::MAX_FILE), "AirDrop file too large");
    Ok(Offer {
        device: device_name(sender_computer_name)?,
        name: file.file_name,
        archive_name: archive_name.to_owned(),
        transfer_id: transfer_id.map(|t| t.id),
        size: file.file_size,
        batch: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_messages_round_trip() -> Result<()> {
        assert_eq!(parse::<serde_json::Value>(&discover()?)?, json!({}));
        assert_eq!(receiver(&reply()?)?, "RustyFiles");
        let response: serde_json::Value = parse(&reply()?)?;
        assert_eq!(response["DeviceSupportFlags"], super::super::FLAGS);
        assert!(receiver(&binary(json!({"StatusCode": 401}))?).is_err());
        let (id, request) = ask("123456abcdef", "café.png", 325)?;
        assert_ne!(id, ask("123456abcdef", "café.png", 325)?.0);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'A' | b'B'));
        let received = offer(&request)?;
        assert_eq!(received.device, "RustyFiles");
        assert_eq!(received.name, "café.png");
        assert_eq!(received.size, Some(325));
        assert_eq!(received.transfer_id.as_ref(), Some(&id));
        let fields: serde_json::Value = parse(&request)?;
        assert_eq!(fields["SenderID"], "123456abcdef");
        assert_eq!(fields["TransferID"], json!({"id": id}));
        assert_eq!(fields["TransferType"], json!({"files": {}}));
        assert_eq!(fields["Items"], json!([]));
        assert_eq!(fields["Files"][0]["FileBomPath"], "./café.png");
        Ok(())
    }

    #[test]
    fn legacy_offers_omit_transfer_fields_and_size() -> Result<()> {
        let file = json!({"FileName": "ok", "FileBomPath": "./ok", "FileIsDirectory": false, "ConvertMediaFormats": 0});
        let received = offer(&binary(json!({"SenderComputerName": "A", "Files": [file]}))?)?;
        assert_eq!(received.name, "ok");
        assert!(received.transfer_id.is_none() && received.size.is_none());
        Ok(())
    }

    #[test]
    fn only_one_safe_staging_folder_may_precede_the_offered_name() -> Result<()> {
        let request = |path: &str| offer(&binary(json!({"SenderComputerName": "Phone", "Files": [
            {"FileName": "ok", "FileBomPath": path, "FileIsDirectory": false}
        ]}))?);
        let file = request("./stage/ok")?;
        assert_eq!(file.name, "ok");
        assert_eq!(file.archive_name, "stage/ok");
        for bad in ["../ok", "./../ok", "././ok", "./stage//ok", "./a/b/ok", "./C:/ok", "./stage/other"] {
            assert!(request(bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn reject_links_invalid_transfer_ids_and_inconsistent_sizes() -> Result<()> {
        let (id, request) = ask("123456abcdef", "ok", 0)?;
        let fields: serde_json::Value = parse(&request)?;
        for (key, bad) in [
            ("TransferType", json!({"links": {}})),
            ("Items", json!(["https://example.org"])),
            ("TransferID", json!(id)),
            ("TransferID", json!({"id": "invalid"})),
            ("TransferID", json!({"id": "00000000-0000-4000-8000-00000000000a"})),
        ] {
            let mut altered = fields.clone();
            altered[key] = bad;
            assert!(offer(&binary(altered)?).is_err(), "{key}");
        }
        for key in ["TransferType", "TransferID"] {
            let mut altered = fields.clone();
            altered.as_object_mut().unwrap().remove(key);
            assert!(offer(&binary(altered)?).is_err());
        }
        let mut altered = fields;
        for bad in [json!(-1), json!(cpio::MAX_FILE + 1)] {
            altered["Files"][0]["FileSize"] = bad;
            assert!(offer(&binary(altered.clone())?).is_err());
        }
        altered["Files"][0].as_object_mut().unwrap().remove("FileSize");
        assert!(offer(&binary(altered)?).is_err());
        Ok(())
    }

    #[test]
    fn reject_unsafe_or_ambiguous_offers() -> Result<()> {
        assert!(offer(b"bplist00").is_err());
        assert!(ask("invalid", "ok", 0).is_err());
        assert!(ask("123456abcdef", "../bad", 0).is_err());
        assert!(ask("123456abcdef", "ok", cpio::MAX_FILE + 1).is_err());
        assert!(receiver(&binary(json!({"ReceiverComputerName": "A\nB"}))?).is_err());
        let file = json!({"FileName": "ok", "FileBomPath": "./ok", "FileIsDirectory": false});
        for files in [json!([]), json!([file, file]),
            json!([{"FileName": "folder", "FileBomPath": "./another/folder", "FileIsDirectory": true}]),
            json!([{"FileName": "../bad", "FileBomPath": "./../bad", "FileIsDirectory": false}]),
            json!([{"FileName": "ok", "FileBomPath": "./other", "FileIsDirectory": false}]),
            json!([{"FileName": "a\u{202e}txt", "FileBomPath": "./a\u{202e}txt", "FileIsDirectory": false}])] {
            assert!(offer(&binary(json!({"SenderComputerName": "A", "Files": files}))?).is_err());
        }
        assert!(offer(&binary(json!({"SenderComputerName": "\u{2066}A", "Files": [file]}))?).is_err());
        Ok(())
    }
}
