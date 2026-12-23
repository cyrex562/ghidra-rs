
undefined1 * FUN_100188a8(float param_1,undefined1 *param_2)

{
  int iVar1;
  undefined1 *puVar2;
  undefined1 *extraout_r0;
  float fVar3;
  uint in_fpscr;
  uint uVar4;
  undefined1 local_c [4];
  
  if (NAN(param_1)) {
    return param_2;
  }
  fVar3 = ABS(param_1);
  iVar1 = (int)param_1 >> 0x1f;
  puVar2 = (undefined1 *)-iVar1;
  if ((uint)fVar3 < 0x42aeac50) {
    if ((uint)fVar3 < 0x3eb17219) {
      if ((uint)fVar3 < 0x39000001) {
        return local_c;
      }
      uVar4 = 0;
      goto LAB_10018988;
    }
    if (0x3f851592 < (uint)fVar3) goto LAB_1001894c;
    uVar4 = ((uint)puVar2 ^ 1) + iVar1;
  }
  else {
    if (0x7f800000 < (uint)fVar3) {
      return puVar2;
    }
    if ((-1 < (int)param_1) && (0x42b17217 < (uint)fVar3)) {
      return puVar2;
    }
    if ((0x7fffffff < (uint)param_1) && (0x42cff1b4 < (uint)fVar3)) {
      return puVar2;
    }
LAB_1001894c:
    uVar4 = (uint)(*(float *)(&DAT_100328c0 + iVar1 * -4) + param_1 * 1.442695);
  }
  VectorSignedToFloat(uVar4,(byte)((in_fpscr & 0xfffffff) >> 0x16) & 3);
LAB_10018988:
  if (uVar4 == 0) {
    return (undefined1 *)0x0;
  }
  FUN_10018a38(uVar4);
  return extraout_r0;
}

