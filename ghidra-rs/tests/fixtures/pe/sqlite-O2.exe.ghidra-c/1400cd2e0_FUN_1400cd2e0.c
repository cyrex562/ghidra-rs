
void FUN_1400cd2e0(longlong *param_1,uint param_2,undefined8 *param_3)

{
  double dVar1;
  uint uVar2;
  short sVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  bool bVar6;
  int iVar7;
  undefined7 extraout_var;
  int iVar8;
  int iVar9;
  int iVar10;
  undefined8 local_b8 [14];
  ulonglong local_48;
  undefined8 uStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  double local_28;
  undefined8 uStack_20;
  
  bVar6 = FUN_1400cdd60(param_1,param_2,param_3,&local_48);
  if ((int)CONCAT71(extraout_var,bVar6) != 0) {
    return;
  }
  if (uStack_20._3_1_ != '\0') {
    uVar2 = local_38._4_4_;
    goto LAB_1400cd4e0;
  }
  if ((byte)uStack_20 == '\0') {
    if (uStack_20._2_1_ == '\0') {
      iVar10 = 1;
      iVar8 = 2000;
      iVar7 = 1;
LAB_1400cd35b:
      if (uStack_20._1_1_ == '\0') {
        iVar9 = iVar10 + 0xc;
        if (2 < iVar10) {
          iVar9 = iVar10;
        }
        iVar8 = iVar8 - (uint)(iVar10 < 3);
        sVar3 = (short)((uint)(iVar8 * -0x147b) >> 0x10);
        local_48 = (ulonglong)
                   (((double)(int)(iVar7 + (iVar8 * 0x8ead + 0xa445afcU) / 100 +
                                   (iVar9 * 0x4ab51 + 0x4ab51) / 10000 +
                                  ((iVar8 * 0x147b >> 0x15) - (iVar8 * 0x147b >> 0x1f)) +
                                  (int)(short)(((sVar3 >> 3) - (sVar3 >> 0xf)) + 2)) + -1524.5) *
                   86400000.0);
        uStack_20 = CONCAT71(uStack_20._1_7_,1);
        goto LAB_1400cd42d;
      }
    }
    else if (0xffffc686 < (int)uStack_40 - 10000U) {
      iVar8 = (int)uStack_40;
      iVar10 = uStack_40._4_4_;
      iVar7 = (int)local_38;
      goto LAB_1400cd35b;
    }
    local_38 = 0;
    uStack_30 = 0;
    local_48 = 0;
    uStack_40 = 0;
    uStack_20 = 0x1000000000000;
  }
LAB_1400cd42d:
  uVar4 = uStack_20;
  dVar1 = (double)((longlong)(local_48 + 43200000) % 86400000) / 1000.0;
  uVar2 = (int)dVar1 / 0xe10;
  local_38 = CONCAT44(uVar2,(int)local_38);
  iVar8 = (int)dVar1 % 0xe10;
  uStack_30 = CONCAT44(uStack_30._4_4_,iVar8 / 0x3c);
  local_28 = (double)(iVar8 % 0x3c) + (dVar1 - (double)(int)dVar1);
  uStack_20._0_2_ = (ushort)(byte)uStack_20;
  uVar5 = uStack_20;
  uStack_20._4_4_ = SUB84(uVar4,4);
  uStack_20._0_4_ = CONCAT13(1,(int3)uVar5);
LAB_1400cd4e0:
  FUN_140005f30(100,(longlong)local_b8,(undefined1 (*) [16])"%02d:%02d:%02d",
                (double)(ulonglong)uVar2);
  FUN_14000d700(param_1,local_b8,-1,'\x01',(undefined *)0xffffffffffffffff);
  return;
}

