
float2 __cdecl __floatuntihf(ulong128 param_1)

{
  int iVar1;
  int iVar2;
  char cVar3;
  uint uVar4;
  char cVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  
  if (((uint)param_1 != 0 || param_1._8_4_ != 0) || (param_1._4_4_ != 0 || param_1._12_4_ != 0)) {
    iVar1 = 0x1f;
    if (param_1._8_4_ != 0) {
      for (; param_1._8_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1._12_4_ != 0) {
      for (; param_1._12_4_ >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar6 = (byte)iVar1 ^ 0x1f | 0x20;
    if (param_1._12_4_ != 0) {
      bVar6 = (byte)iVar2 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar7 = (byte)iVar2 ^ 0x1f | 0x20;
    if (param_1._4_4_ != 0) {
      bVar7 = (byte)iVar1 ^ 0x1f;
    }
    bVar7 = bVar7 + 0x40;
    if (param_1._8_4_ != 0 || param_1._12_4_ != 0) {
      bVar7 = bVar6;
    }
    if (10 < (bVar7 ^ 0x7f)) {
      cVar5 = '\0';
      for (uVar4 = param_1._4_4_; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        cVar5 = cVar5 + '\x01';
      }
      bVar6 = 0;
      for (uVar4 = (uint)param_1; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        bVar6 = bVar6 + 1;
      }
      bVar8 = cVar5 + 0x20;
      if ((uint)param_1 != 0) {
        bVar8 = bVar6;
      }
      cVar5 = '\0';
      for (uVar4 = param_1._12_4_; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        cVar5 = cVar5 + '\x01';
      }
      cVar3 = '\0';
      for (uVar4 = param_1._8_4_; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar5 = cVar5 + ' ';
      if (param_1._8_4_ != 0) {
        cVar5 = cVar3;
      }
      bVar6 = cVar5 + 0x40;
      if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
        bVar6 = bVar8;
      }
      param_1._0_4_ =
           CONCAT31(SUB163((undefined1  [16])param_1 >> 0x28,0),bVar6 == (0x74 - bVar7 & 0x7f));
      if (0xf < (bVar7 ^ 0x7f)) goto LAB_0042c91d;
    }
    param_1._0_4_ = (uint)(byte)(0x8e - bVar7) << 10;
  }
LAB_0042c91d:
  return (float2)(uint)param_1;
}

