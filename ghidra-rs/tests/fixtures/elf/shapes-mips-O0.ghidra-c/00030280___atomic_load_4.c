
u32 __atomic_load_4(u32 *src)

{
  SYNC(0);
  return *src;
}

