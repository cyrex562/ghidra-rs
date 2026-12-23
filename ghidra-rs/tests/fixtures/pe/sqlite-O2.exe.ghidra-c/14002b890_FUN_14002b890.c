
int FUN_14002b890(longlong *param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  longlong *plVar3;
  code *pcVar4;
  int iVar5;
  uint uVar6;
  ulonglong uVar7;
  longlong local_28;
  int local_1c;
  
  if ((char)param_1[2] != '\0') {
    return 0;
  }
  iVar5 = (**(code **)(*param_1 + 0x38))(*param_1,param_1[0x25],0,&local_1c);
  if (iVar5 != 0) {
    return iVar5;
  }
  if (local_1c == 0) {
    if (*(char *)((longlong)param_1 + 9) == '\x05') {
      *(undefined1 *)((longlong)param_1 + 9) = 0;
      return 0;
    }
    return 0;
  }
  lVar1 = param_1[0x24];
  if (((lVar1 == 0) || (*(short *)(lVar1 + 0x3c) < 0)) ||
     (uVar6 = *(uint *)(lVar1 + 0x5c), uVar6 == 0)) {
    lVar1 = *(longlong *)param_1[9];
    if (lVar1 != 0) {
      local_28 = 0;
      iVar5 = (**(code **)(lVar1 + 0x30))((longlong *)param_1[9],&local_28);
      if (iVar5 != 0) {
        return iVar5;
      }
      uVar2 = param_1[0x18];
      uVar7 = (local_28 + uVar2) - 1;
      if ((uVar7 | uVar2) >> 0x20 == 0) {
        uVar6 = (uint)((uVar7 & 0xffffffff) / (uVar2 & 0xffffffff));
      }
      else {
        uVar6 = (uint)((longlong)uVar7 / (longlong)uVar2);
      }
      goto LAB_14002b94d;
    }
LAB_14002b9b5:
    pcVar4 = *(code **)(*param_1 + 0x30);
    if (pcVar4 == (code *)0x0) {
      iVar5 = 0;
    }
    else {
      iVar5 = (*pcVar4)(*param_1,param_1[0x25],0);
    }
  }
  else {
LAB_14002b94d:
    if (*(uint *)((longlong)param_1 + 0xbc) < uVar6) {
      *(uint *)((longlong)param_1 + 0xbc) = uVar6;
    }
    else if (uVar6 == 0) goto LAB_14002b9b5;
    iVar5 = 0xe;
    if ((*(char *)((longlong)param_1 + 0x11) == '\0') &&
       (((char)param_1[1] != '\0' ||
        ((1 < **(int **)param_1[9] && (*(longlong *)(*(int **)param_1[9] + 0x1a) != 0)))))) {
      plVar3 = (longlong *)param_1[10];
      if (*plVar3 != 0) {
        (**(code **)(*plVar3 + 8))(plVar3);
        *plVar3 = 0;
      }
      iVar5 = FUN_14002ba00(param_1);
      if (iVar5 == 0) {
        *(undefined1 *)((longlong)param_1 + 9) = 5;
        *(undefined1 *)((longlong)param_1 + 0x15) = 0;
        iVar5 = 0;
      }
    }
  }
  return iVar5;
}

