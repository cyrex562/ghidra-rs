
void FUN_140006c80(longlong param_1,longlong *param_2,longlong *param_3,int param_4,char param_5)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  char *_Str2;
  undefined8 *puVar5;
  longlong lVar6;
  bool bVar7;
  char *_Str1;
  undefined8 *puVar8;
  
  lVar6 = param_2[2];
  if (param_5 == '\0') {
    _Str1 = *(char **)(param_1 + 8);
    if ((_Str1 == *(char **)(lVar6 + 8)) ||
       (iVar4 = strcmp(_Str1,*(char **)(lVar6 + 8)), iVar4 == 0)) goto LAB_140006ddc;
    _Str2 = *(char **)(*param_2 + 8);
    if (_Str1 == _Str2) goto LAB_140006df9;
  }
  else {
    if (param_1 == lVar6) {
LAB_140006ddc:
      if ((param_3 == (longlong *)param_2[1]) && (*(int *)((longlong)param_2 + 0x34) != 1)) {
        *(int *)((longlong)param_2 + 0x34) = param_4;
      }
      return;
    }
    _Str1 = *(char **)(param_1 + 8);
    iVar4 = strcmp(_Str1,*(char **)(lVar6 + 8));
    if (iVar4 == 0) goto LAB_140006ddc;
    if (param_1 == *param_2) goto LAB_140006df9;
    _Str2 = *(char **)(*param_2 + 8);
  }
  iVar4 = strcmp(_Str1,_Str2);
  if (iVar4 != 0) {
    uVar1 = *(uint *)(param_1 + 0x14);
    uVar2 = *(uint *)(param_1 + 0x20);
    lVar6 = (longlong)((int)uVar2 >> 8);
    if ((uVar2 & 1) != 0) {
      lVar6 = *(longlong *)(*param_3 + lVar6);
    }
    iVar4 = 2;
    if ((uVar2 & 2) != 0) {
      iVar4 = param_4;
    }
    (**(code **)(**(longlong **)(param_1 + 0x18) + 0x30))
              (*(longlong **)(param_1 + 0x18),param_2,lVar6 + (longlong)param_3,iVar4,param_5);
    if (uVar1 < 2) {
      return;
    }
    puVar8 = (undefined8 *)((ulonglong)uVar1 * 0x10 + param_1 + 0x18);
    puVar5 = (undefined8 *)(param_1 + 0x28);
    if (((*(uint *)(param_1 + 0x10) & 2) != 0) || (*(int *)((longlong)param_2 + 0x3c) == 1)) {
      do {
        if (*(char *)((longlong)param_2 + 0x4e) != '\0') {
          return;
        }
        uVar1 = *(uint *)(puVar5 + 1);
        lVar6 = (longlong)((int)uVar1 >> 8);
        if ((uVar1 & 1) != 0) {
          lVar6 = *(longlong *)(*param_3 + lVar6);
        }
        iVar4 = param_4;
        if ((uVar1 & 2) == 0) {
          iVar4 = 2;
        }
        (**(code **)(*(longlong *)*puVar5 + 0x30))
                  ((longlong *)*puVar5,param_2,lVar6 + (longlong)param_3,iVar4,param_5);
        puVar5 = puVar5 + 2;
      } while (puVar5 < puVar8);
      return;
    }
    if ((*(uint *)(param_1 + 0x10) & 1) == 0) {
      while( true ) {
        if (*(char *)((longlong)param_2 + 0x4e) != '\0') {
          return;
        }
        if (*(int *)((longlong)param_2 + 0x3c) == 1) break;
        uVar1 = *(uint *)(puVar5 + 1);
        lVar6 = (longlong)((int)uVar1 >> 8);
        if ((uVar1 & 1) != 0) {
          lVar6 = *(longlong *)(*param_3 + lVar6);
        }
        iVar4 = param_4;
        if ((uVar1 & 2) == 0) {
          iVar4 = 2;
        }
        (**(code **)(*(longlong *)*puVar5 + 0x30))
                  ((longlong *)*puVar5,param_2,lVar6 + (longlong)param_3,iVar4,param_5);
        puVar5 = puVar5 + 2;
        if (puVar8 <= puVar5) {
          return;
        }
      }
      return;
    }
    while( true ) {
      if (*(char *)((longlong)param_2 + 0x4e) != '\0') {
        return;
      }
      if ((*(int *)((longlong)param_2 + 0x3c) == 1) && ((int)param_2[6] == 1)) break;
      uVar1 = *(uint *)(puVar5 + 1);
      lVar6 = (longlong)((int)uVar1 >> 8);
      if ((uVar1 & 1) != 0) {
        lVar6 = *(longlong *)(*param_3 + lVar6);
      }
      iVar4 = param_4;
      if ((uVar1 & 2) == 0) {
        iVar4 = 2;
      }
      (**(code **)(*(longlong *)*puVar5 + 0x30))
                ((longlong *)*puVar5,param_2,lVar6 + (longlong)param_3,iVar4,param_5);
      puVar5 = puVar5 + 2;
      if (puVar8 <= puVar5) {
        return;
      }
    }
    return;
  }
LAB_140006df9:
  if ((param_3 == (longlong *)param_2[4]) || (param_3 == (longlong *)param_2[5])) {
    if (param_4 == 1) {
      *(undefined4 *)(param_2 + 7) = 1;
      return;
    }
    return;
  }
  *(int *)(param_2 + 7) = param_4;
  if (*(int *)((longlong)param_2 + 0x44) != 4) {
    uVar1 = *(uint *)(param_1 + 0x14);
    if ((ulonglong)uVar1 == 0) {
      *(undefined4 *)((longlong)param_2 + 0x44) = 4;
    }
    else {
      puVar5 = (undefined8 *)(param_1 + 0x18);
      bVar7 = false;
      bVar3 = false;
      do {
        *(undefined2 *)((longlong)param_2 + 0x4c) = 0;
        uVar2 = *(uint *)(puVar5 + 1);
        lVar6 = (longlong)((int)uVar2 >> 8);
        if ((uVar2 & 1) != 0) {
          lVar6 = *(longlong *)(*param_3 + lVar6);
        }
        (**(code **)(*(longlong *)*puVar5 + 0x28))
                  ((longlong *)*puVar5,param_2,param_3,lVar6 + (longlong)param_3,
                   ((uVar2 & 2) == 0) + '\x01',param_5);
        if (*(char *)((longlong)param_2 + 0x4e) != '\0') break;
        if (*(char *)((longlong)param_2 + 0x4d) == '\x01') {
          if (*(char *)((longlong)param_2 + 0x4c) == '\x01') {
            if ((int)param_2[6] == 1) {
LAB_140006ed4:
              *(undefined4 *)((longlong)param_2 + 0x44) = 3;
              return;
            }
            bVar7 = true;
            bVar3 = true;
            if ((*(byte *)(param_1 + 0x10) & 2) == 0) goto LAB_140006ed4;
          }
          else {
            bVar7 = true;
            if ((*(byte *)(param_1 + 0x10) & 1) == 0) goto LAB_140006eea;
          }
        }
        puVar5 = puVar5 + 2;
      } while (puVar5 < (undefined8 *)(param_1 + (ulonglong)uVar1 * 0x10 + 0x18));
      if (bVar7) {
LAB_140006eea:
        *(undefined4 *)((longlong)param_2 + 0x44) = 3;
      }
      else {
        *(undefined4 *)((longlong)param_2 + 0x44) = 4;
      }
      if (bVar3) {
        return;
      }
    }
  }
  param_2[5] = (longlong)param_3;
  *(int *)(param_2 + 8) = (int)param_2[8] + 1;
  if (*(int *)((longlong)param_2 + 0x3c) != 1) {
    return;
  }
  if ((int)param_2[6] == 2) {
    *(undefined1 *)((longlong)param_2 + 0x4e) = 1;
    return;
  }
  return;
}

