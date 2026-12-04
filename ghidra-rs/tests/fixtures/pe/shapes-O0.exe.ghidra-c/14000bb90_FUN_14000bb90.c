
void FUN_14000bb90(ulonglong *param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  undefined7 extraout_var;
  ulonglong uVar6;
  uint uVar7;
  ulonglong local_d8;
  ulonglong uStack_d0;
  ulonglong local_c8;
  ulonglong uStack_c0;
  ushort uStack_aa;
  ulonglong local_a8;
  ulonglong uStack_a0;
  
  uVar4 = *param_1;
  uVar3 = param_1[1];
  local_d8 = uVar4;
  uStack_d0 = uVar3;
  local_c8 = uVar4;
  uStack_c0 = uVar3;
  local_a8 = uVar4;
  uStack_a0 = uVar3;
  bVar5 = FUN_1400200f0((longlong *)&local_d8,(longlong *)&local_c8);
  if (((int)CONCAT71(extraout_var,bVar5) == 0) &&
     (uStack_aa = (ushort)(uVar3 >> 0x30), (uStack_aa & 0x7fff) < 0x7fff)) {
    uVar7 = uStack_aa & 0x7fff;
    if ((uVar3 & 0x7fff000000000000) == 0) {
      uVar6 = uVar3 << 1 | uVar4 >> 0x3f;
      lVar1 = 0x3f;
      if (uVar6 != 0) {
        for (; uVar6 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      lVar2 = 0x3f;
      if (uVar4 * 2 != 0) {
        for (; uVar4 * 2 >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      uVar7 = ((uint)lVar2 ^ 0x3f) + 0x40;
      if (uVar6 != 0) {
        uVar7 = (uint)lVar1 ^ 0x3f;
      }
      uVar7 = 0xf - uVar7;
    }
    if (((param_2 < 0) && (param_2 <= (int)-uVar7)) && ((int)(-0x70 - uVar7) <= param_2)) {
      for (; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x8000000000000000) {
      }
      lVar1 = 0;
      if (uVar4 != 0) {
        for (; (uVar4 >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
        }
      }
    }
  }
  return;
}

