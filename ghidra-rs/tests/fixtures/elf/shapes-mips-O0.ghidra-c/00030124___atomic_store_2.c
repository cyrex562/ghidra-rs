
void __atomic_store_2(u16 *dst,u16 value)

{
  SYNC(0);
  *dst = value;
  SYNC(0);
  return;
}

