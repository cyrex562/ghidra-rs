
/* WARNING: Removing unreachable block (ram,0x00101780) */
/* WARNING: Removing unreachable block (ram,0x00101790) */

undefined8 list_free(longlong param_1)

{
  if (param_1 != 0) {
    do {
      param_1 = *(longlong *)(param_1 + 8);
      FUN_00101790();
    } while (param_1 != 0);
  }
  return 0;
}

