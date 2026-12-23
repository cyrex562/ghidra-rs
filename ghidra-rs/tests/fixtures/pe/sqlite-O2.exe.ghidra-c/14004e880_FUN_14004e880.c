
void FUN_14004e880(longlong *param_1,longlong param_2,char *param_3)

{
  undefined8 uVar1;
  undefined4 uVar2;
  
  uVar2 = 7;
  if (*(char *)(*param_1 + 99) == '\0') {
    if (*(longlong *)param_1[1] != 0) {
      return;
    }
    if ((*(uint *)(param_1 + 3) & 3) == 0) {
      if ((*(byte *)(*param_1 + 0x30) & 1) == 0) {
        uVar1 = FUN_140011980();
        if ((param_3 != (char *)0x0) && (*param_3 != '\0')) {
          uVar1 = FUN_140011980();
        }
        *(undefined8 *)param_1[1] = uVar1;
        uVar1 = 0x20499;
      }
      else {
        uVar1 = 0x20492;
      }
      uVar2 = 0xb;
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar1)
      ;
    }
    else {
      uVar1 = FUN_140011980();
      *(undefined8 *)param_1[1] = uVar1;
      uVar2 = 1;
    }
  }
  *(undefined4 *)((longlong)param_1 + 0x14) = uVar2;
  return;
}

