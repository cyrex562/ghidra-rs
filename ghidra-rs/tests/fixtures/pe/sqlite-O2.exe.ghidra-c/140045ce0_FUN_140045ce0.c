
int FUN_140045ce0(uint *param_1,int *param_2)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  uint uVar5;
  int iVar4;
  uint uVar6;
  ulonglong uVar7;
  
  uVar5 = param_1[3];
  uVar2 = param_2[3];
  uVar1 = (ushort)param_1[2];
  if (((*(ushort *)(param_2 + 2) | uVar1) & 0x4000) == 0) {
    uVar6 = uVar2;
    if ((int)uVar5 < (int)uVar2) {
      uVar6 = uVar5;
    }
    iVar3 = FUN_1400d1db0(*(longlong *)(param_1 + 4),*(longlong *)(param_2 + 4),(longlong)(int)uVar6
                         );
    iVar4 = uVar5 - uVar2;
    if (iVar3 != 0) {
      iVar4 = iVar3;
    }
  }
  else {
    if ((uVar1 & 0x4000 & *(ushort *)(param_2 + 2)) == 0) {
      if ((uVar1 & 0x4000) != 0) {
        if (0 < (int)uVar2) {
          uVar7 = 0;
          do {
            if (*(char *)(*(longlong *)(param_2 + 4) + uVar7) != '\0') {
              return -1;
            }
            uVar7 = uVar7 + 1;
          } while (uVar2 != uVar7);
        }
        return *param_1 - uVar2;
      }
      if (0 < (int)uVar5) {
        uVar7 = 0;
        do {
          if (*(char *)(*(longlong *)(param_1 + 4) + uVar7) != '\0') {
            return 1;
          }
          uVar7 = uVar7 + 1;
        } while (uVar5 != uVar7);
      }
    }
    else {
      uVar5 = *param_1;
    }
    iVar4 = uVar5 - *param_2;
  }
  return iVar4;
}

