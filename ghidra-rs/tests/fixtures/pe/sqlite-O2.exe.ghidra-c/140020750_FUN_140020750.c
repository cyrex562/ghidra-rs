
undefined8 FUN_140020750(longlong param_1,int param_2)

{
  int iVar1;
  longlong lVar2;
  
  iVar1 = *(int *)(param_1 + 0x10);
  if (param_2 != iVar1) {
    lVar2 = *(longlong *)(param_1 + 8);
    if (param_2 < 2) {
      if (param_2 == 1) {
        if (iVar1 < 2) {
          if (*(int *)(lVar2 + 0x34) != 0) {
            return 5;
          }
          *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
        }
        else {
          *(undefined4 *)(lVar2 + 0x34) = 0;
        }
      }
      else {
        if (1 < iVar1) {
          *(undefined4 *)(lVar2 + 0x34) = 0;
        }
        *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + -1;
      }
    }
    else {
      if ((*(byte *)(lVar2 + 0x2c) & 4) != 0) {
        return 8;
      }
      if (iVar1 < 2) {
        if (*(int *)(lVar2 + 0x34) != 0) {
          return 5;
        }
        *(undefined4 *)(lVar2 + 0x34) = 1;
      }
    }
    *(int *)(param_1 + 0x10) = param_2;
  }
  return 0;
}

