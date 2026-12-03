
void __aeabi_memmove(u8 *dest,u8 *src,usize n)

{
  memmoveFast(dest,src,n);
  return;
}

