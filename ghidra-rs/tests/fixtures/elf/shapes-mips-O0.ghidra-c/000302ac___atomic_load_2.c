
u16 __atomic_load_2(u16 *src)

{
  SYNC(0);
  return *src;
}

