
void walMerge(long param_1,void *param_2,int param_3,long *param_4,int *param_5,void *param_6)

{
  ushort uVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  size_t __n;
  ushort uVar8;
  uint uVar9;
  
  iVar6 = *param_5;
  if ((0 < iVar6) || (0 < param_3)) {
    lVar3 = *param_4;
    lVar7 = 1;
    iVar5 = 0;
    iVar4 = 0;
    do {
      if (iVar4 < param_3) {
        uVar8 = *(ushort *)((long)param_2 + (long)iVar4 * 2);
        uVar9 = *(uint *)(param_1 + (ulong)uVar8 * 4);
        if (iVar5 < iVar6) {
          uVar1 = *(ushort *)(lVar3 + (long)iVar5 * 2);
          uVar2 = *(uint *)(param_1 + (ulong)uVar1 * 4);
          if (uVar2 <= uVar9) {
            uVar9 = uVar2;
            uVar8 = uVar1;
            goto LAB_0040566b;
          }
        }
        iVar4 = iVar4 + 1;
      }
      else {
        uVar8 = *(ushort *)(lVar3 + (long)iVar5 * 2);
        uVar9 = *(uint *)(param_1 + (ulong)uVar8 * 4);
LAB_0040566b:
        iVar5 = iVar5 + 1;
      }
      *(ushort *)((long)param_6 + lVar7 * 2 + -2) = uVar8;
      if (iVar4 < param_3) {
        if (*(uint *)(param_1 + (ulong)*(ushort *)((long)param_2 + (long)iVar4 * 2) * 4) == uVar9) {
          iVar4 = iVar4 + 1;
          goto LAB_004056ab;
        }
      }
      else {
LAB_004056ab:
        if ((iVar6 <= iVar5) && (param_3 <= iVar4)) goto code_r0x004056b4;
      }
      lVar7 = lVar7 + 1;
    } while( true );
  }
  __n = 0;
  iVar6 = 0;
LAB_004056bc:
  *param_4 = (long)param_2;
  *param_5 = iVar6;
  memcpy(param_2,param_6,__n);
  return;
code_r0x004056b4:
  iVar6 = (int)lVar7;
  __n = (long)iVar6 * 2;
  goto LAB_004056bc;
}

