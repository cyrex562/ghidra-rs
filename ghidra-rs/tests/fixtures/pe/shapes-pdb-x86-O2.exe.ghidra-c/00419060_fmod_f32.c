
float __cdecl fmod_f32(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  float10 in_ST0;
  uint in_XMM0_Da;
  float in_XMM1_Da;
  
  if ((((int)in_XMM1_Da * 2 == 0) ||
      (uVar3 = in_XMM0_Da >> 0x17 & 0xff, uVar3 == 0xff || NAN(in_XMM1_Da))) ||
     (in_XMM0_Da * 2 <= (uint)((int)in_XMM1_Da * 2))) goto LAB_0041909a;
  uVar4 = (uint)in_XMM1_Da >> 0x17 & 0xff;
  if (uVar3 == 0) {
    uVar3 = 0;
    for (iVar1 = in_XMM0_Da << 9; -1 < iVar1; iVar1 = iVar1 * 2) {
      uVar3 = uVar3 - 1;
    }
    uVar6 = in_XMM0_Da << (1U - (char)uVar3 & 0x1f);
    if (uVar4 == 0) goto LAB_00419101;
LAB_004190c4:
    uVar5 = (uint)in_XMM1_Da & 0x7fffff | 0x800000;
    if ((int)uVar3 <= (int)uVar4) goto LAB_004190d4;
LAB_00419137:
    do {
      uVar2 = uVar6 - uVar5;
      if ((-1 < (int)uVar2) && (uVar6 = uVar2, uVar2 == 0)) goto LAB_0041909a;
      uVar3 = uVar3 - 1;
      uVar6 = uVar6 * 2;
    } while ((int)uVar4 < (int)uVar3);
    uVar5 = uVar6 - uVar5;
  }
  else {
    uVar6 = in_XMM0_Da & 0x7fffff | 0x800000;
    if (uVar4 != 0) goto LAB_004190c4;
LAB_00419101:
    uVar4 = 0;
    for (iVar1 = (int)in_XMM1_Da << 9; -1 < iVar1; iVar1 = iVar1 * 2) {
      uVar4 = uVar4 - 1;
    }
    uVar5 = (int)in_XMM1_Da << (1U - (char)uVar4 & 0x1f);
    if ((int)uVar4 < (int)uVar3) goto LAB_00419137;
LAB_004190d4:
    uVar5 = uVar6 - uVar5;
  }
  if ((((int)uVar5 < 0) || (uVar6 = uVar5, uVar5 != 0)) && (uVar6 < 0x800000)) {
    do {
      bVar7 = uVar6 < 0x400000;
      uVar6 = uVar6 * 2;
    } while (bVar7);
  }
LAB_0041909a:
  return (float)in_ST0;
}

