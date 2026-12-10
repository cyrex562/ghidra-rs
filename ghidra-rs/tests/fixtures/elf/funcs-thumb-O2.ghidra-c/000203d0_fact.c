
int fact(uint param_1)

{
  bool bVar1;
  undefined1 auVar2 [16];
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  
  iVar3 = 1;
  if (1 < (int)param_1) {
    uVar4 = param_1;
    if (4 < param_1) {
      auVar8._8_8_ = 0xfffffffdfffffffe;
      auVar8._0_8_ = 0xffffffff00000000;
      uVar5 = param_1 - 1 & 0xfffffffc;
      auVar7._8_8_ = SUB168((undefined1  [16])0x0,8);
      auVar7._0_8_ = 0x100000001;
      auVar7 = *(undefined1 (*) [16])(auVar7 << 0x40 | auVar7);
      auVar9._8_8_ = CONCAT44(param_1,param_1);
      auVar9._0_8_ = CONCAT44(param_1,param_1);
      auVar9 = VectorAdd(auVar9,auVar8,4);
      auVar2._8_8_ = SUB168((undefined1  [16])0x0,8);
      auVar2._0_8_ = 0x300000003;
      uVar4 = uVar5;
      do {
        auVar7 = VectorMultiply(auVar9,auVar7,4);
        uVar4 = uVar4 - 4;
        auVar9 = VectorAdd(auVar9,~*(undefined1 (*) [16])(auVar2 << 0x40 | auVar2),4);
      } while (uVar4 != 0);
      uVar6 = VectorMultiply(auVar7._0_8_,auVar7._8_8_,4);
      iVar3 = (int)uVar6 * (int)((ulonglong)uVar6 >> 0x20);
      uVar4 = param_1 - uVar5;
      if (param_1 - 1 == uVar5) {
        return iVar3;
      }
    }
    do {
      iVar3 = uVar4 * iVar3;
      bVar1 = 2 < uVar4;
      uVar4 = uVar4 - 1;
    } while (bVar1);
  }
  return iVar3;
}

