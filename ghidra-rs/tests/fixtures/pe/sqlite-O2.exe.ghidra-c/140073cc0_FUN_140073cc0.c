
int FUN_140073cc0(longlong *param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
                 undefined4 param_5,longlong *param_6,uint param_7)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((longlong)param_1 + 0x9c)) {
    lVar3 = (longlong)iVar1;
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    lVar4 = param_1[0x12];
    *(undefined1 *)(lVar4 + lVar3 * 0x18) = param_2;
    *(undefined2 *)(lVar4 + 2 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar4 + 4 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar4 + 8 + lVar3 * 0x18) = param_4;
    *(undefined4 *)(lVar4 + 0xc + lVar3 * 0x18) = param_5;
    *(undefined8 *)(lVar4 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar4 + 1 + lVar3 * 0x18) = 0;
  }
  else {
    iVar1 = FUN_1400535b0((longlong)param_1,param_2,param_3,param_4,param_5);
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    iVar2 = iVar1;
    if (iVar1 < 0) {
      iVar2 = (int)param_1[0x13] + -1;
    }
    lVar4 = (longlong)iVar2 * 0x18 + param_1[0x12];
    if (((int)param_7 < 0) && (*(char *)(lVar4 + 1) == '\0')) {
      if (param_7 == 0xfffffffd) {
        *(int *)(lVar4 + 0x10) = (int)param_6;
        *(undefined1 *)(lVar4 + 1) = 0xfd;
      }
      else if (param_6 != (longlong *)0x0) {
        *(longlong **)(lVar4 + 0x10) = param_6;
        *(char *)(lVar4 + 1) = (char)param_7;
        if (param_7 == 0xfffffff4) {
          *(int *)(param_6 + 3) = (int)param_6[3] + 1;
        }
      }
    }
    else {
      FUN_1400537b0(param_1,lVar4,param_6,param_7);
    }
  }
  else if (param_7 != 0xfffffff4) {
    FUN_14002fc30(*param_1,param_7,param_6);
  }
  return iVar1;
}

