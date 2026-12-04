
void FUN_1400039b0(longlong param_1,longlong param_2,longlong *param_3,undefined4 param_4)

{
  uint uVar1;
  uint uVar2;
  char *_Str2;
  longlong *plVar3;
  int iVar4;
  longlong *plVar5;
  longlong lVar6;
  undefined4 uVar7;
  ulonglong uVar8;
  bool bVar9;
  
  _Str2 = *(char **)(*(longlong *)(param_2 + 0x10) + 8);
  if ((*(char **)(param_1 + 8) == _Str2) ||
     (iVar4 = strcmp(*(char **)(param_1 + 8),_Str2), iVar4 == 0)) {
    if (*(int *)(param_2 + 0x3c) == 0) {
      *(longlong **)(param_2 + 0x20) = param_3;
      *(undefined4 *)(param_2 + 0x30) = param_4;
      *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_2 + 0x50);
      *(undefined4 *)(param_2 + 0x3c) = 1;
    }
    else if ((*(longlong *)(param_2 + 0x28) == *(longlong *)(param_2 + 0x50)) &&
            (*(longlong **)(param_2 + 0x20) == param_3)) {
      if (*(int *)(param_2 + 0x30) == 2) {
        *(undefined4 *)(param_2 + 0x30) = param_4;
      }
    }
    else {
      *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
      *(undefined4 *)(param_2 + 0x30) = 2;
      *(undefined1 *)(param_2 + 0x4e) = 1;
    }
  }
  else {
    uVar1 = *(uint *)(param_1 + 0x14);
    uVar2 = *(uint *)(param_1 + 0x20);
    plVar5 = param_3;
    if (*(char *)(param_2 + 0x4f) == '\x01') {
      lVar6 = (longlong)((int)uVar2 >> 8);
      if ((uVar2 & 1) != 0) {
        lVar6 = *(longlong *)(*param_3 + lVar6);
      }
    }
    else if ((uVar2 & 1) == 0) {
      lVar6 = (longlong)((int)uVar2 >> 8);
    }
    else {
      *(undefined8 *)(param_2 + 0x50) = *(undefined8 *)(*(longlong *)(param_1 + 0x18) + 8);
      lVar6 = 0;
      plVar5 = (longlong *)0x0;
    }
    plVar3 = *(longlong **)(param_1 + 0x18);
    uVar7 = param_4;
    if ((uVar2 & 2) == 0) {
      uVar7 = 2;
    }
    (**(code **)(*plVar3 + 0x38))(plVar3,param_2,lVar6 + (longlong)plVar5,uVar7);
    if (1 < uVar1) {
      uVar8 = param_1 + 0x38;
      do {
        uVar2 = *(uint *)(uVar8 - 8);
        plVar5 = param_3;
        if (*(char *)(param_2 + 0x4f) == '\x01') {
          lVar6 = (longlong)((int)uVar2 >> 8);
          if ((uVar2 & 1) != 0) {
            lVar6 = *(longlong *)(*param_3 + lVar6);
          }
        }
        else if ((uVar2 & 1) == 0) {
          lVar6 = (longlong)((int)uVar2 >> 8);
        }
        else {
          *(undefined8 *)(param_2 + 0x50) = *(undefined8 *)(*(longlong *)(uVar8 - 0x10) + 8);
          lVar6 = 0;
          plVar5 = (longlong *)0x0;
        }
        uVar7 = param_4;
        if ((uVar2 & 2) == 0) {
          uVar7 = 2;
        }
        (**(code **)(**(longlong **)(uVar8 - 0x10) + 0x38))
                  (*(longlong **)(uVar8 - 0x10),param_2,lVar6 + (longlong)plVar5,uVar7);
      } while ((*(char *)(param_2 + 0x4e) == '\0') &&
              (bVar9 = uVar8 < (ulonglong)uVar1 * 0x10 + param_1 + 0x18, uVar8 = uVar8 + 0x10, bVar9
              ));
    }
  }
  return;
}

