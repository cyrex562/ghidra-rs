
void disableTerm(int *param_1,long *param_2)

{
  char *pcVar1;
  int iVar2;
  int iVar3;
  ushort uVar4;
  int iVar5;
  ulong uVar6;
  
  uVar4 = *(ushort *)((long)param_2 + 0x12);
  if ((uVar4 & 4) == 0) {
    iVar2 = *param_1;
    iVar5 = 0;
    if (iVar2 == 0) {
      uVar6 = *(ulong *)(param_1 + 0x16);
      iVar5 = 0;
      if ((uVar6 & param_2[6]) == 0) goto LAB_0040501a;
      return;
    }
LAB_00405000:
    if ((*(byte *)(*param_2 + 4) & 1) != 0) {
      uVar6 = *(ulong *)(param_1 + 0x16);
      if ((uVar6 & param_2[6]) != 0) {
        return;
      }
      if (iVar5 != 0) goto LAB_00405054;
LAB_0040501a:
      do {
        *(ushort *)((long)param_2 + 0x12) = uVar4 | 4;
        iVar3 = (int)param_2[3];
        while( true ) {
          if (iVar3 < 0) {
            return;
          }
          param_2 = (long *)((long)iVar3 * 0x38 + *(long *)(param_2[1] + 0x20));
          pcVar1 = (char *)((long)param_2 + 0x16);
          *pcVar1 = *pcVar1 + -1;
          if (*pcVar1 != '\0') {
            return;
          }
          uVar4 = *(ushort *)((long)param_2 + 0x12);
          if ((uVar4 & 4) != 0) {
            return;
          }
          iVar5 = iVar5 + 1;
          if (iVar2 != 0) goto LAB_00405000;
          if ((uVar6 & param_2[6]) != 0) {
            return;
          }
LAB_00405054:
          if ((uVar4 & 0x400) == 0) break;
          *(ushort *)((long)param_2 + 0x12) = uVar4 | 0x200;
          iVar3 = (int)param_2[3];
        }
      } while( true );
    }
  }
  return;
}

