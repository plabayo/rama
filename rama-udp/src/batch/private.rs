pub trait DatagramSenderExtSealed {}
impl<T: super::DatagramSender + ?Sized> DatagramSenderExtSealed for T {}

pub trait DatagramSocketExtSealed {}
impl<T: super::DatagramSocket + ?Sized> DatagramSocketExtSealed for T {}
