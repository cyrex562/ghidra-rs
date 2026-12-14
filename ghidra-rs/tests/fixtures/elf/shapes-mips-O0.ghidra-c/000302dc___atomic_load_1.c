
u8 __atomic_load_1(u8 *src)

{
  SYNC(0);
  return *src;
}

