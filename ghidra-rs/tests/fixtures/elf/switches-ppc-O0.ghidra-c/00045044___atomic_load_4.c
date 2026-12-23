
u32 __atomic_load_4(u32 *src)

{
  sync(0);
  instructionSynchronize();
  return *src;
}

