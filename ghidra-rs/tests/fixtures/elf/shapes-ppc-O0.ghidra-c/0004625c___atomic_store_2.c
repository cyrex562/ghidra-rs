
void __atomic_store_2(u16 *dst,u16 value)

{
  sync(0);
  *dst = value;
  return;
}

