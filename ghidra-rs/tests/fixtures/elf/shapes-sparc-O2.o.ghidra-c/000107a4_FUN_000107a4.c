
/* WARNING: Removing unreachable block (ram,0x000107a4) */

undefined4 FUN_000107a4(int param_1)

{
  do {
    param_1 = *(int *)(param_1 + 4);
    FUN_000107a4();
  } while (param_1 != 0);
  return 0;
}

