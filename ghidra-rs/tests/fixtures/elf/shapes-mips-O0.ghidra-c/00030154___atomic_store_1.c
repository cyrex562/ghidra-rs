
void __atomic_store_1(u8 *dst,u8 value)

{
  SYNC(0);
  *dst = value;
  SYNC(0);
  return;
}

