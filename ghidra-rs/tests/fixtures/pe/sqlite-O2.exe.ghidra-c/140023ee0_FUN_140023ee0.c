
int FUN_140023ee0(longlong param_1,int param_2,uint *param_3)

{
  longlong lVar1;
  ushort uVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  longlong lVar9;
  uint uVar10;
  longlong local_68;
  int local_60;
  longlong local_58;
  ulonglong local_50;
  uint *local_48;
  
  uVar3 = *(uint *)(param_1 + 0x58);
  if ((uVar3 == 0) || ((*(short *)(param_1 + 0x3c) == 0 && (*(char *)(param_1 + 0x46) == '\0')))) {
    *param_3 = 0;
  }
  else {
    uVar7 = 0;
    iVar6 = (int)((ulonglong)(uVar3 + 0x1000) + 0xffffffff021 >> 0xc);
    iVar8 = (int)((ulonglong)(*(int *)(param_1 + 0x78) + 0x1000) + 0xffffffff021 >> 0xc);
    if (iVar8 <= iVar6) {
      local_50 = (ulonglong)(param_2 * 0x17f & 0x1fff);
      local_58 = (longlong)iVar8;
      lVar9 = (longlong)iVar6;
      local_48 = param_3;
      do {
        if (lVar9 < *(int *)(param_1 + 0x28)) {
          local_68 = *(longlong *)(*(longlong *)(param_1 + 0x30) + lVar9 * 8);
          iVar8 = 0;
          if (local_68 == 0) goto LAB_140023faa;
        }
        else {
LAB_140023faa:
          uVar5 = FUN_140025900(param_1,(int)lVar9,&local_68);
          iVar8 = (int)uVar5;
          if (local_68 == 0) {
            return iVar8 + (uint)(iVar8 == 0);
          }
        }
        lVar1 = local_68 + 0x4000;
        if (lVar9 == 0) {
          local_68 = local_68 + 0x88;
          local_60 = 0;
        }
        else {
          local_60 = (int)lVar9 * 0x1000 + -0x22;
        }
        if (iVar8 != 0) {
          return iVar8;
        }
        uVar2 = *(ushort *)(lVar1 + local_50 * 2);
        if (uVar2 != 0) {
          uVar7 = 0;
          iVar8 = -0x2001;
          uVar5 = local_50;
          do {
            uVar10 = local_60 + (uint)uVar2;
            if (((uVar10 <= uVar3) && (*(uint *)(param_1 + 0x78) <= uVar10)) &&
               (*(int *)(local_68 + -4 + (ulonglong)uVar2 * 4) == param_2)) {
              uVar7 = uVar10;
            }
            iVar8 = iVar8 + 1;
            if (iVar8 == 0) {
              FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                            2.65300971172837e-314,0xf857);
              return 0xb;
            }
            uVar5 = (ulonglong)((int)uVar5 + 1U & 0x1fff);
            uVar2 = *(ushort *)(lVar1 + uVar5 * 2);
          } while (uVar2 != 0);
          if (uVar7 != 0) goto LAB_1400240c7;
        }
        bVar4 = local_58 < lVar9;
        lVar9 = lVar9 + -1;
      } while (bVar4);
      uVar7 = 0;
LAB_1400240c7:
      param_3 = local_48;
    }
    *param_3 = uVar7;
  }
  return 0;
}

