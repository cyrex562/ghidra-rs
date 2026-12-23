
void FUN_140078780(ulonglong *param_1,ushort *param_2,int param_3,int param_4,byte param_5)

{
  ushort uVar1;
  byte *pbVar2;
  longlong lVar3;
  char cVar4;
  uint uVar5;
  longlong lVar6;
  ulonglong uVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  char *pcVar11;
  uint uVar12;
  byte bVar13;
  int iVar14;
  undefined1 local_90 [8];
  code *local_88;
  code *local_80;
  short local_6c;
  undefined4 local_68;
  ulonglong *local_60;
  longlong *local_58;
  int local_4c;
  uint local_48;
  byte local_42;
  byte local_41;
  
  iVar14 = *(int *)param_2;
  if (0 < iVar14) {
    local_42 = param_5 & 1;
    local_41 = local_42 ^ 0x4f;
    local_58 = (longlong *)param_1[2];
    bVar13 = param_5 & 0xfd;
    if (*(char *)((longlong)param_1 + 0x23) != '\0') {
      bVar13 = param_5;
    }
    local_4c = param_4 + -1;
    local_48 = (uint)local_41;
    iVar9 = 0;
    local_60 = param_1;
    do {
      pbVar2 = *(byte **)(param_2 + 4);
      if (((bVar13 & 4) == 0) || (uVar1 = param_2[0x10], uVar1 == 0)) {
        if ((bVar13 & 2) != 0) {
          local_6c = 2;
          local_88 = FUN_14007bef0;
          local_80 = FUN_14007c060;
          local_68 = 0;
          if ((pbVar2 == (byte *)0x0) ||
             (FUN_14007c080((longlong)local_90,(longlong)pbVar2), local_6c != 0)) {
            FUN_140077ee0((longlong *)local_60,pbVar2,(ulonglong)(uint)(iVar9 + param_3));
            goto LAB_14007883d;
          }
        }
        uVar12 = param_3 + iVar9;
        uVar7 = FUN_140074a40(local_60,pbVar2,(ulonglong)uVar12);
        uVar5 = (uint)uVar7;
        if (uVar5 != uVar12) {
          if (local_42 != 0) {
            pcVar11 = &DAT_14011eb68;
            cVar4 = DAT_14011eb68;
            if (*(char *)(*local_58 + 99) == '\0') {
              pcVar11 = (char *)(local_58[0x12] + (longlong)(int)local_58[0x13] * 0x18 + -0x18);
              cVar4 = *pcVar11;
            }
            if ((((cVar4 == 'N') &&
                 (iVar8 = *(int *)(pcVar11 + 0xc) + 1, *(int *)(pcVar11 + 4) + iVar8 == uVar5)) &&
                (*(int *)(pcVar11 + 8) + iVar8 == uVar12)) && (*(short *)(pcVar11 + 2) == 0)) {
              *(int *)(pcVar11 + 0xc) = iVar8;
              goto LAB_14007883d;
            }
          }
          iVar8 = (int)local_58[0x13];
          lVar6 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)local_58 + 0x9c)) {
            *(int *)(local_58 + 0x13) = iVar8 + 1;
            lVar3 = local_58[0x12];
            *(byte *)(lVar3 + lVar6 * 0x18) = local_41;
            *(undefined2 *)(lVar3 + 2 + lVar6 * 0x18) = 0;
            *(uint *)(lVar3 + 4 + lVar6 * 0x18) = uVar5;
            *(uint *)(lVar3 + 8 + lVar6 * 0x18) = uVar12;
            *(undefined4 *)(lVar3 + 0xc + lVar6 * 0x18) = 0;
            *(undefined8 *)(lVar3 + 0x10 + lVar6 * 0x18) = 0;
            *(undefined1 *)(lVar3 + 1 + lVar6 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)local_58,(char)local_48,uVar5,uVar12,0);
          }
        }
      }
      else if ((bVar13 & 8) == 0) {
        iVar10 = (uint)uVar1 + local_4c;
        iVar8 = (int)local_58[0x13];
        lVar6 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)local_58 + 0x9c)) {
          *(int *)(local_58 + 0x13) = iVar8 + 1;
          lVar3 = local_58[0x12];
          *(byte *)(lVar3 + lVar6 * 0x18) = local_41;
          *(undefined2 *)(lVar3 + 2 + lVar6 * 0x18) = 0;
          *(int *)(lVar3 + 4 + lVar6 * 0x18) = iVar10;
          *(int *)(lVar3 + 8 + lVar6 * 0x18) = iVar9 + param_3;
          *(undefined4 *)(lVar3 + 0xc + lVar6 * 0x18) = 0;
          *(undefined8 *)(lVar3 + 0x10 + lVar6 * 0x18) = 0;
          *(undefined1 *)(lVar3 + 1 + lVar6 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)local_58,(char)local_48,iVar10,iVar9 + param_3,0);
        }
      }
      else {
        iVar9 = iVar9 + -1;
        iVar14 = iVar14 + -1;
      }
LAB_14007883d:
      iVar9 = iVar9 + 1;
      param_2 = param_2 + 0x10;
    } while (iVar9 < iVar14);
  }
  return;
}

