
int FUN_00401010(uint param_1)

{
  undefined1 auVar1 [16];
  bool bVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  undefined8 uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  if ((int)param_1 < 2) {
    iVar4 = 1;
  }
  else {
    if (param_1 < 5) {
      iVar4 = 1;
      uVar3 = param_1;
    }
    else {
      auVar9._8_8_ = 0xfffffffdfffffffe;
      auVar9._0_8_ = 0xffffffff00000000;
      uVar6 = param_1 - 1 & 0xfffffffc;
      auVar8._8_8_ = SUB168((undefined1  [16])0x0,8);
      auVar8._0_8_ = 0x100000001;
      auVar8 = *(undefined1 (*) [16])(auVar8 << 0x40 | auVar8);
      auVar10._8_8_ = CONCAT44(param_1,param_1);
      auVar10._0_8_ = CONCAT44(param_1,param_1);
      uVar3 = param_1 - uVar6;
      auVar10 = VectorAdd(auVar10,auVar9,4);
      auVar1._8_8_ = SUB168((undefined1  [16])0x0,8);
      auVar1._0_8_ = 0x300000003;
      uVar5 = uVar6;
      do {
        auVar8 = VectorMultiply(auVar10,auVar8,4);
        uVar5 = uVar5 - 4;
        auVar10 = VectorAdd(auVar10,~*(undefined1 (*) [16])(auVar1 << 0x40 | auVar1),4);
      } while (uVar5 != 0);
      uVar7 = VectorMultiply(auVar8._0_8_,auVar8._8_8_,4);
      iVar4 = (int)uVar7 * (int)((ulonglong)uVar7 >> 0x20);
      if (param_1 - 1 == uVar6) {
        return iVar4;
      }
    }
    do {
      iVar4 = uVar3 * iVar4;
      bVar2 = 2 < uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar2);
  }
  return iVar4;
}

