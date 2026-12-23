
ulonglong FUN_140026690(longlong *param_1)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  code *pcVar6;
  undefined4 extraout_var;
  
  bVar1 = *(byte *)((longlong)param_1 + 0x15);
  if (bVar1 == 6) {
    uVar5 = (ulonglong)*(uint *)(param_1 + 6);
  }
  else {
    uVar5 = 0;
    if (1 < bVar1) {
      if (param_1[0x24] == 0) {
        if ((bVar1 == 2) || (*(longlong *)param_1[10] == 0)) {
          iVar3 = FUN_140026790(param_1,0,0);
          uVar5 = CONCAT44(extraout_var,iVar3);
          if ((bVar1 != 2) && (*(char *)((longlong)param_1 + 0x13) == '\0')) {
            *(undefined4 *)(param_1 + 6) = 4;
            *(undefined1 *)((longlong)param_1 + 0x15) = 6;
            param_1[0x21] = (longlong)FUN_140025ee0;
            return uVar5;
          }
        }
        else {
          uVar5 = FUN_140027670(param_1,0);
        }
      }
      else {
        uVar4 = FUN_140026f50((longlong)param_1,2,-1);
        uVar2 = FUN_140026790(param_1,(uint)*(byte *)(param_1 + 3),0);
        uVar5 = (ulonglong)uVar2;
        if ((int)uVar4 != 0) {
          uVar5 = uVar4 & 0xffffffff;
        }
      }
      uVar2 = (uint)uVar5;
      if (((char)uVar5 == '\r') || ((uVar2 & 0xff) == 10)) {
        *(uint *)(param_1 + 6) = uVar2;
        *(undefined1 *)((longlong)param_1 + 0x15) = 6;
        if (uVar2 == 0) {
          if (*(char *)((longlong)param_1 + 0x1b) == '\0') {
            pcVar6 = FUN_140026150;
          }
          else {
            pcVar6 = FUN_140025ef0;
          }
          param_1[0x21] = (longlong)pcVar6;
          uVar5 = 0;
        }
        else {
          param_1[0x21] = (longlong)FUN_140025ee0;
        }
      }
    }
  }
  return uVar5;
}

