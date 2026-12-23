
void FUN_140080140(longlong *param_1,byte *param_2,uint param_3)

{
  char cVar1;
  int iVar2;
  longlong lVar3;
  uint uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  undefined1 uVar7;
  longlong lVar8;
  longlong lVar9;
  undefined1 local_58 [8];
  code *local_50;
  code *local_48;
  short local_34;
  undefined4 local_30;
  
  if (*(char *)((longlong)param_1 + 0x23) == '\0') {
    lVar8 = *param_1;
    if (param_2 == (byte *)0x0) {
      pbVar5 = (byte *)0x0;
      cVar1 = *(char *)(lVar8 + 99);
      goto joined_r0x0001400801d8;
    }
  }
  else {
    local_34 = 2;
    local_50 = FUN_14007bef0;
    local_48 = FUN_14007c060;
    local_30 = 0;
    if ((param_2 == (byte *)0x0) ||
       (FUN_14007c080((longlong)local_58,(longlong)param_2), local_34 != 0)) {
      FUN_140077ee0(param_1,param_2,(ulonglong)param_3);
      return;
    }
    lVar8 = *param_1;
  }
  pbVar5 = (byte *)FUN_14007fd20(lVar8,(char *)param_2,0,(undefined8 *)0x0);
  cVar1 = *(char *)(lVar8 + 99);
joined_r0x0001400801d8:
  if ((cVar1 == '\0') && (param_1[2] != 0)) {
    uVar6 = FUN_140074a40((ulonglong *)param_1,pbVar5,(ulonglong)param_3);
    uVar4 = (uint)uVar6;
    if (uVar4 != param_3) {
      if ((pbVar5 == (byte *)0x0) || (uVar7 = 0x4e, (pbVar5[6] & 0x20) == 0)) {
        uVar7 = 0x4f;
      }
      lVar3 = param_1[2];
      iVar2 = *(int *)(lVar3 + 0x98);
      lVar9 = (longlong)iVar2;
      if (iVar2 < *(int *)(lVar3 + 0x9c)) {
        *(int *)(lVar3 + 0x98) = iVar2 + 1;
        lVar3 = *(longlong *)(lVar3 + 0x90);
        *(undefined1 *)(lVar3 + lVar9 * 0x18) = uVar7;
        *(undefined2 *)(lVar3 + 2 + lVar9 * 0x18) = 0;
        *(uint *)(lVar3 + 4 + lVar9 * 0x18) = uVar4;
        *(uint *)(lVar3 + 8 + lVar9 * 0x18) = param_3;
        *(undefined4 *)(lVar3 + 0xc + lVar9 * 0x18) = 0;
        *(undefined8 *)(lVar3 + 0x10 + lVar9 * 0x18) = 0;
        *(undefined1 *)(lVar3 + 1 + lVar9 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar3,uVar7,uVar4,param_3,0);
      }
    }
  }
  if (pbVar5 != (byte *)0x0) {
    FUN_14004fd70(lVar8,(char *)pbVar5);
  }
  return;
}

