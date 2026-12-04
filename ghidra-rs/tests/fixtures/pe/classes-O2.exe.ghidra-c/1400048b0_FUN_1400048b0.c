
void FUN_1400048b0(longlong param_1,longlong param_2,longlong param_3,longlong *param_4,int param_5,
                  char param_6)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  int iVar4;
  byte bVar5;
  char *_Str1;
  char *_Str2;
  undefined8 *puVar6;
  longlong lVar7;
  byte bVar8;
  byte bVar9;
  
  lVar7 = *(longlong *)(param_2 + 0x10);
  if (param_6 == '\0') {
    _Str1 = *(char **)(param_1 + 8);
    _Str2 = *(char **)(lVar7 + 8);
    if (_Str1 != _Str2) goto LAB_140004900;
  }
  else if (param_1 != lVar7) {
    _Str1 = *(char **)(param_1 + 8);
    _Str2 = *(char **)(lVar7 + 8);
LAB_140004900:
    iVar4 = strcmp(_Str1,_Str2);
    if (iVar4 != 0) {
      bVar9 = *(byte *)(param_2 + 0x4c);
      bVar8 = *(byte *)(param_2 + 0x4d);
      uVar1 = *(uint *)(param_1 + 0x14);
      *(undefined1 *)(param_2 + 0x4c) = 0;
      *(undefined1 *)(param_2 + 0x4d) = 0;
      uVar2 = *(uint *)(param_1 + 0x20);
      lVar7 = (longlong)((int)uVar2 >> 8);
      if ((uVar2 & 1) != 0) {
        lVar7 = *(longlong *)(*param_4 + lVar7);
      }
      iVar4 = param_5;
      if ((uVar2 & 2) == 0) {
        iVar4 = 2;
      }
      (**(code **)(**(longlong **)(param_1 + 0x18) + 0x28))
                (*(longlong **)(param_1 + 0x18),param_2,param_3,lVar7 + (longlong)param_4,iVar4,
                 param_6);
      bVar5 = *(byte *)(param_2 + 0x4c);
      bVar3 = *(byte *)(param_2 + 0x4d);
      bVar9 = bVar9 | bVar5;
      bVar8 = bVar8 | bVar3;
      if (1 < uVar1) {
        puVar6 = (undefined8 *)(param_1 + 0x28);
        do {
          if (*(char *)(param_2 + 0x4e) != '\0') break;
          if (bVar5 == 1) {
            if (*(int *)(param_2 + 0x30) == 1) break;
            bVar5 = *(byte *)(param_1 + 0x10) & 2;
joined_r0x000140004a09:
            if (bVar5 == 0) break;
          }
          else if (bVar3 == 1) {
            bVar5 = *(byte *)(param_1 + 0x10) & 1;
            goto joined_r0x000140004a09;
          }
          *(undefined2 *)(param_2 + 0x4c) = 0;
          uVar2 = *(uint *)(puVar6 + 1);
          lVar7 = (longlong)((int)uVar2 >> 8);
          if ((uVar2 & 1) != 0) {
            lVar7 = *(longlong *)(*param_4 + lVar7);
          }
          iVar4 = param_5;
          if ((uVar2 & 2) == 0) {
            iVar4 = 2;
          }
          (**(code **)(*(longlong *)*puVar6 + 0x28))
                    ((longlong *)*puVar6,param_2,param_3,lVar7 + (longlong)param_4,iVar4,param_6);
          bVar5 = *(byte *)(param_2 + 0x4c);
          bVar3 = *(byte *)(param_2 + 0x4d);
          bVar9 = bVar9 | bVar5;
          bVar8 = bVar8 | bVar3;
          puVar6 = puVar6 + 2;
        } while (puVar6 < (undefined8 *)(param_1 + (ulonglong)uVar1 * 0x10 + 0x18));
      }
      *(byte *)(param_2 + 0x4c) = bVar9;
      *(byte *)(param_2 + 0x4d) = bVar8;
      return;
    }
  }
  *(undefined1 *)(param_2 + 0x4d) = 1;
  if (param_4 != *(longlong **)(param_2 + 8)) {
    return;
  }
  *(undefined1 *)(param_2 + 0x4c) = 1;
  if (*(longlong *)(param_2 + 0x20) == 0) {
    *(longlong *)(param_2 + 0x20) = param_3;
    *(int *)(param_2 + 0x30) = param_5;
    *(undefined4 *)(param_2 + 0x3c) = 1;
    iVar4 = param_5;
  }
  else {
    if (*(longlong *)(param_2 + 0x20) != param_3) {
      *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
      goto LAB_140004a89;
    }
    iVar4 = *(int *)(param_2 + 0x30);
    if (*(int *)(param_2 + 0x30) == 2) {
      *(int *)(param_2 + 0x30) = param_5;
      iVar4 = param_5;
    }
  }
  if (iVar4 != 1) {
    return;
  }
  if (*(int *)(param_2 + 0x48) != 1) {
    return;
  }
LAB_140004a89:
  *(undefined1 *)(param_2 + 0x4e) = 1;
  return;
}

