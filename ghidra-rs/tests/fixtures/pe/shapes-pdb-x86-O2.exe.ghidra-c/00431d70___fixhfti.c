
undefined1 __cdecl __fixhfti(ulong128 *param_1,float2 param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  bool bVar9;
  bool bVar10;
  uint local_30 [8];
  
  uVar4 = (ushort)param_2 >> 10 & 0x1f;
  if (uVar4 < 0xf) {
    local_30[0] = 0;
    uVar7 = 0;
    uVar6 = 0;
    uVar5 = 0;
  }
  else if (uVar4 == 0x1f) {
    local_30[0] = -(uint)(-1 < (short)param_2);
    uVar5 = (uint)(-1 < (short)param_2 != 0);
    uVar7 = -uVar5;
    uVar5 = (uint)(uVar5 != 0);
    uVar6 = -uVar5;
    uVar5 = 0x80000000 - (uVar5 != 0);
  }
  else {
    local_30[0] = (ushort)param_2 & 0x3ff | 0x400;
    if (uVar4 < 0x19) {
      uVar7 = 0;
      uVar6 = 0;
      uVar5 = 0;
      local_30[0] = local_30[0] >> (9 - (byte)((ushort)param_2 >> 10) & 0xf);
    }
    else {
      bVar3 = (char)uVar4 + 0x67;
      local_30[3] = 0;
      local_30[2] = 0;
      local_30[1] = 0;
      iVar8 = (int)(char)-(bVar3 >> 3 & 0xc);
      uVar7 = *(uint *)((int)local_30 + iVar8 + 8);
      uVar1 = *(uint *)((int)local_30 + iVar8 + 4);
      uVar5 = *(int *)((int)local_30 + iVar8 + 0xc) << (bVar3 & 0x1f) |
              uVar7 >> 0x20 - (bVar3 & 0x1f);
      uVar6 = uVar7 << (bVar3 & 0x1f) | uVar1 >> 0x20 - (bVar3 & 0x1f);
      uVar7 = uVar1 << (bVar3 & 0x1f) | *(uint *)((int)local_30 + iVar8) >> 0x20 - (bVar3 & 0x1f);
      local_30[0] = *(uint *)((int)local_30 + iVar8) << (bVar3 & 0x1f);
    }
    if ((short)param_2 < 0) {
      bVar9 = local_30[0] != 0;
      local_30[0] = -local_30[0];
      bVar10 = uVar7 != 0;
      uVar1 = -uVar7;
      uVar7 = uVar1 - bVar9;
      uVar1 = (uint)(bVar10 || uVar1 < bVar9);
      bVar9 = uVar6 != 0;
      uVar2 = -uVar6;
      uVar6 = uVar2 - uVar1;
      uVar5 = -(uint)(bVar9 || uVar2 < uVar1) - uVar5;
    }
  }
  *(uint *)param_1 = local_30[0];
  *(uint *)((int)param_1 + 4) = uVar7;
  *(uint *)((int)param_1 + 8) = uVar6;
  *(uint *)((int)param_1 + 0xc) = uVar5;
  return (char)param_1;
}

