
void FUN_14007ab60(longlong *param_1,char *param_2,int param_3)

{
  char cVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  int iVar5;
  byte *pbVar6;
  ulonglong uVar7;
  undefined1 uVar8;
  longlong lVar9;
  
  lVar3 = *param_1;
  if (param_2 == (char *)0x0) {
    pbVar6 = (byte *)0x0;
    cVar1 = *(char *)(lVar3 + 99);
  }
  else {
    pbVar6 = (byte *)FUN_14007fd20(lVar3,param_2,0,(undefined8 *)0x0);
    cVar1 = *(char *)(lVar3 + 99);
  }
  if ((cVar1 == '\0') && (param_1[2] != 0)) {
    uVar7 = FUN_140074a40((ulonglong *)param_1,pbVar6,(ulonglong)(uint)param_3);
    iVar5 = (int)uVar7;
    if (iVar5 != param_3) {
      if ((pbVar6 == (byte *)0x0) || (uVar8 = 0x4e, (pbVar6[6] & 0x20) == 0)) {
        uVar8 = 0x4f;
      }
      lVar4 = param_1[2];
      iVar2 = *(int *)(lVar4 + 0x98);
      lVar9 = (longlong)iVar2;
      if (iVar2 < *(int *)(lVar4 + 0x9c)) {
        *(int *)(lVar4 + 0x98) = iVar2 + 1;
        lVar4 = *(longlong *)(lVar4 + 0x90);
        *(undefined1 *)(lVar4 + lVar9 * 0x18) = uVar8;
        *(undefined2 *)(lVar4 + 2 + lVar9 * 0x18) = 0;
        *(int *)(lVar4 + 4 + lVar9 * 0x18) = iVar5;
        *(int *)(lVar4 + 8 + lVar9 * 0x18) = param_3;
        *(undefined4 *)(lVar4 + 0xc + lVar9 * 0x18) = 0;
        *(undefined8 *)(lVar4 + 0x10 + lVar9 * 0x18) = 0;
        *(undefined1 *)(lVar4 + 1 + lVar9 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar4,uVar8,iVar5,param_3,0);
      }
    }
  }
  if (pbVar6 == (byte *)0x0) {
    return;
  }
  FUN_14004fd70(lVar3,(char *)pbVar6);
  return;
}

