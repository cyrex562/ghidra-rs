
uint FUN_14007a500(longlong *param_1,byte *param_2,int *param_3)

{
  byte bVar1;
  uint uVar2;
  byte bVar3;
  byte *pbVar4;
  longlong lVar5;
  uint uVar6;
  undefined1 local_78 [8];
  code *local_70;
  code *local_68;
  short local_54;
  undefined4 local_50;
  uint local_44;
  
  bVar1 = *param_2;
  bVar3 = bVar1;
  if (bVar1 == 0xaf) {
    bVar3 = param_2[2];
  }
  pbVar4 = param_2;
  if (bVar3 != 0xb0) {
    if (bVar3 != 0x89) goto LAB_14007a54c;
    pbVar4 = *(byte **)(param_2 + 0x20);
  }
  uVar2 = **(uint **)(pbVar4 + 0x20);
  if ((ulonglong)uVar2 != 1) {
    *param_3 = 0;
    if (bVar1 == 0x89) {
      uVar2 = FUN_140078d80(param_1,(char *)param_2);
      return uVar2;
    }
    uVar6 = (int)param_1[7] + 1;
    *(uint *)(param_1 + 7) = (int)param_1[7] + uVar2;
    local_44 = uVar6;
    if (0 < (int)uVar2) {
      lVar5 = 0;
      do {
        pbVar4 = *(byte **)(*(longlong *)(param_2 + 0x20) + 8 + lVar5);
        if (*(char *)((longlong)param_1 + 0x23) == '\0') {
LAB_14007a5c0:
          FUN_14007ab60(param_1,(char *)pbVar4,uVar6);
        }
        else {
          local_54 = 2;
          local_70 = FUN_14007bef0;
          local_68 = FUN_14007c060;
          local_50 = 0;
          if (pbVar4 != (byte *)0x0) {
            FUN_14007c080((longlong)local_78,(longlong)pbVar4);
            if (local_54 == 0) goto LAB_14007a5c0;
          }
          FUN_140077ee0(param_1,pbVar4,(ulonglong)uVar6);
        }
        uVar6 = uVar6 + 1;
        lVar5 = lVar5 + 0x20;
      } while ((ulonglong)uVar2 * 0x20 != lVar5);
    }
    return local_44;
  }
LAB_14007a54c:
  uVar2 = FUN_140077c70(param_1,param_2,param_3);
  return uVar2;
}

