
ulonglong FUN_140042c30(undefined8 param_1,longlong param_2,ulonglong *param_3)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  byte *pbVar7;
  uint uVar8;
  ulonglong local_98 [7];
  longlong local_60;
  ushort local_58;
  uint local_54;
  byte *local_50;
  int local_40;
  undefined8 local_38;
  
  FUN_14002d200(param_2);
  uVar4 = *(uint *)(param_2 + 0x40);
  local_58 = 0;
  local_40 = 0;
  local_50 = *(byte **)(param_2 + 0x38);
  uVar6 = *(int *)(*(longlong *)(param_2 + 0x88) + 0x58) - (int)local_50;
  uVar8 = 0;
  if (0 < (int)uVar6) {
    uVar8 = uVar6;
  }
  if ((int)(uint)*(ushort *)(param_2 + 0x44) <= (int)uVar6) {
    uVar8 = (uint)*(ushort *)(param_2 + 0x44);
  }
  local_38 = param_1;
  if (uVar8 < uVar4) {
    uVar5 = FUN_1400401d0(param_2,0,(ulonglong)uVar4,&local_60);
    if ((int)uVar5 != 0) {
      return uVar5 & 0xffffffff;
    }
  }
  else {
    local_58 = 0x1010;
    local_54 = uVar4;
  }
  pbVar3 = local_50;
  bVar1 = *local_50;
  uVar5 = (ulonglong)bVar1;
  if ((char)bVar1 < '\0') {
    bVar2 = local_50[1];
    if (-1 < (char)bVar2) {
      uVar5 = (ulonglong)((bVar1 & 0x7f) << 7 | (uint)bVar2);
      goto LAB_140042d0f;
    }
    if (-1 < (char)local_50[2]) {
      uVar5 = (ulonglong)((bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)local_50[2]);
      goto LAB_140042d0f;
    }
    FUN_140029720(local_50,local_98);
    uVar4 = 0xffffffff;
    uVar5 = local_98[0];
    if (local_98[0] >> 0x20 == 0) goto LAB_140042d0f;
  }
  else {
LAB_140042d0f:
    uVar4 = (uint)uVar5;
    if (uVar4 < 3) goto LAB_140042daa;
  }
  uVar8 = local_54;
  if (uVar4 <= local_54) {
    bVar1 = pbVar3[uVar4 - 1];
    uVar6 = (uint)bVar1;
    if ((char)bVar1 < '\0') {
      pbVar7 = pbVar3 + (uVar4 - 1);
      bVar2 = pbVar7[1];
      if ((char)bVar2 < '\0') {
        if ((char)pbVar7[2] < 0) {
          FUN_140029720(pbVar7,local_98);
          uVar6 = -(uint)(local_98[0] >> 0x20 != 0) | (uint)local_98[0];
        }
        else {
          uVar6 = (bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)pbVar7[2];
        }
      }
      else {
        uVar6 = (bVar1 & 0x7f) << 7 | (uint)bVar2;
      }
    }
    if ((uVar6 != 7 && 0xfffffff6 < uVar6 - 10) && (uVar4 + (byte)(&DAT_1400ff5a0)[uVar6] <= uVar8))
    {
      FUN_140040010(pbVar3 + (uVar8 - (byte)(&DAT_1400ff5a0)[uVar6]),uVar6,local_98);
      *param_3 = local_98[0];
      if (((local_58 & 0x2400) == 0) && (local_40 == 0)) {
        return 0;
      }
      FUN_140032b50(&local_60);
      return 0;
    }
  }
LAB_140042daa:
  if (((local_58 & 0x2400) != 0) || (local_40 != 0)) {
    FUN_140032b50(&local_60);
  }
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x148ae);
  return 0xb;
}

