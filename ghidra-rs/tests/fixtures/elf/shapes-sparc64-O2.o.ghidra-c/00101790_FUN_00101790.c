
/* WARNING: Removing unreachable block (ram,0x00101790) */

undefined8 FUN_00101790(longlong param_1)

{
  do {
    param_1 = *(longlong *)(param_1 + 8);
    FUN_00101790();
  } while (param_1 != 0);
  return 0;
}

