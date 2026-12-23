
/* WARNING: Removing unreachable block (ram,0x00010790) */
/* WARNING: Removing unreachable block (ram,0x000107a4) */

longlong list_free(int param_1,uint param_2)

{
  if (param_1 != 0) {
    do {
      param_1 = *(int *)(param_1 + 4);
      FUN_000107a4();
    } while (param_1 != 0);
  }
  return (ulonglong)param_2 << 0x20;
}

