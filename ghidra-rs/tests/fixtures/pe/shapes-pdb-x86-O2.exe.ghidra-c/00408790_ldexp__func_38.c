
double __cdecl ldexp__func_38(double param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  int in_ECX;
  uint uVar4;
  uint uVar5;
  float10 in_ST0;
  double in_XMM0_Qa;
  uint local_28;
  uint uStack_24;
  
  if (!NAN(in_XMM0_Qa)) {
    local_28 = SUB84(in_XMM0_Qa,0);
    uStack_24 = (uint)((ulonglong)in_XMM0_Qa >> 0x20);
    if ((uStack_24 & 0x7ff00000) >> 0x14 < 0x7ff) {
      uVar4 = uStack_24 >> 0x14 & 0x7ff;
      if (uVar4 == 0) {
        uVar3 = uStack_24 << 1 | local_28 >> 0x1f;
        uVar2 = local_28 * 2;
        uVar4 = 0x1f;
        if (uVar2 != 0) {
          for (; uVar2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
          }
        }
        uVar5 = 0x3f;
        if (uVar2 != 0) {
          uVar5 = uVar4;
        }
        uVar4 = 0x1f;
        if (uVar3 != 0) {
          for (; uVar3 >> uVar4 == 0; uVar4 = uVar4 - 1) {
          }
        }
        uVar4 = uVar4 ^ 0x1f;
        if (uVar3 == 0) {
          uVar4 = (uVar5 ^ 0x1f) + 0x20;
        }
        uVar4 = 0xb - uVar4;
      }
      if (((in_ECX < 0) && (in_ECX <= (int)-uVar4)) && ((int)(-0x34 - uVar4) <= in_ECX)) {
        iVar1 = 0;
        if (uStack_24 != 0) {
          for (; (uStack_24 >> iVar1 & 1) == 0; iVar1 = iVar1 + 1) {
          }
        }
        iVar1 = 0;
        if (local_28 != 0) {
          for (; (local_28 >> iVar1 & 1) == 0; iVar1 = iVar1 + 1) {
          }
        }
      }
    }
  }
  return (double)in_ST0;
}

