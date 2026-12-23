
ulonglong FUN_140042e30(longlong param_1)

{
  ulonglong uVar1;
  int local_14;
  
  uVar1 = FUN_140040f20(*(byte **)(param_1 + 0x38),*(longlong *)(param_1 + 0x58),0,&local_14);
  if ((int)uVar1 == 0) {
    if (local_14 == 0) {
      *(undefined1 *)(param_1 + 3) = 0;
      *(undefined4 *)(param_1 + 0x28) = 0;
      uVar1 = 0;
    }
    else {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x142fd);
      uVar1 = 0xb;
    }
  }
  return uVar1;
}

