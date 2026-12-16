
u8 __atomic_load_1(u8 *src)

{
  sync(0);
  instructionSynchronize();
  return *src;
}

