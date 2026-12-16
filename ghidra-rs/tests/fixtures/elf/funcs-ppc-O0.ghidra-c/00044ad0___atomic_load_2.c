
u16 __atomic_load_2(u16 *src)

{
  sync(0);
  instructionSynchronize();
  return *src;
}

