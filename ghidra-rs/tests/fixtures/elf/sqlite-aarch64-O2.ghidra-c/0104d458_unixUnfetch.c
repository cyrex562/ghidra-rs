
undefined8 unixUnfetch(long param_1,undefined8 param_2,long param_3)

{
  if (param_3 != 0) {
    *(int *)(param_1 + 0x4c) = *(int *)(param_1 + 0x4c) + -1;
    return 0;
  }
  if (*(long *)(param_1 + 0x68) != 0) {
    (*(code *)PTR_munmap_01118940)(*(long *)(param_1 + 0x68),*(undefined8 *)(param_1 + 0x58));
    *(undefined8 *)(param_1 + 0x68) = 0;
    *(undefined8 *)(param_1 + 0x50) = 0;
    *(undefined8 *)(param_1 + 0x58) = 0;
  }
  return 0;
}

