// AirDrop BLE v3. A fresh tag per search and no contact hashes for Everyone mode.
fn airdrop_payload(tag: u32) -> [u8; 20] {
    let [a, b, c, _] = tag.to_le_bytes();
    [0x05, 0x12, 0x40, a, b, c, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Ask nearby receivers to wake their AWDL link only while the sender is browsing.
pub fn airdrop_wake() -> windows::core::Result<impl Drop> {
    use windows::Devices::Bluetooth::Advertisement::{BluetoothLEAdvertisementPublisher, BluetoothLEManufacturerData};
    use windows::Storage::Streams::DataWriter;

    // Discovery runs on its own worker thread. Release the WinRT publisher
    // before uninitializing the apartment on that same thread.
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
    struct Apartment(std::marker::PhantomData<*const ()>);
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { RoUninitialize() };
        }
    }
    struct Wake(BluetoothLEAdvertisementPublisher, Apartment);
    impl Drop for Wake {
        fn drop(&mut self) {
            let _ = self.0.Stop();
        }
    }

    unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
    let apartment = Apartment(std::marker::PhantomData);
    let writer = DataWriter::new()?;
    writer.WriteBytes(&airdrop_payload(windows::core::GUID::new()?.data1))?;
    let data = BluetoothLEManufacturerData::Create(0x004c, &writer.DetachBuffer()?)?;
    let publisher = BluetoothLEAdvertisementPublisher::new()?;
    publisher.Advertisement()?.ManufacturerData()?.Append(&data)?;
    publisher.Start()?;
    Ok(Wake(publisher, apartment))
}

#[test]
fn airdrop_wake_has_no_contact_hashes() {
    let data = airdrop_payload(0x44332211);
    assert_eq!(&data[..11], &[5, 18, 0x40, 0x11, 0x22, 0x33, 0, 0, 0, 0, 3]);
    assert_eq!(&data[11..], &[0; 9]);
}
