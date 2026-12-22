
undefined8 unixUnfetch(long param_1,undefined8 param_2,long param_3)

{
  if (param_3 == 0) {
    if (*(long *)(param_1 + 0x68) != 0) {
      (*(code *)PTR_munmap_004db430)(*(long *)(param_1 + 0x68),*(undefined8 *)(param_1 + 0x58));
      *(undefined8 *)(param_1 + 0x68) = 0;
      *(undefined1 (*) [16])(param_1 + 0x50) = (undefined1  [16])0x0;
      return 0;
    }
  }
  else {
    *(int *)(param_1 + 0x4c) = *(int *)(param_1 + 0x4c) + -1;
  }
  return 0;
}

