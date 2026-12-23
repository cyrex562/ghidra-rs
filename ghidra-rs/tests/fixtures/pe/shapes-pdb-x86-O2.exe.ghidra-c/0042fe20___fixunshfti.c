
undefined1 __cdecl __fixunshfti(ulong128 *param_1,float2 param_2)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint local_30 [8];
  
  uVar2 = (ushort)param_2 >> 10 & 0x1f;
  if (uVar2 < 0xf || (short)param_2 < 0) {
    local_30[0] = 0;
  }
  else {
    if (uVar2 == 0x1f) {
      local_30[0] = 0xffffffff;
      uVar5 = 0xffffffff;
      uVar3 = 0xffffffff;
      uVar4 = 0xffffffff;
      goto LAB_0042feea;
    }
    local_30[0] = (ushort)param_2 & 0x3ff | 0x400;
    bVar1 = (byte)((ushort)param_2 >> 10);
    if (0x18 < uVar2) {
      bVar1 = bVar1 + 0x67;
      local_30[3] = 0;
      local_30[2] = 0;
      local_30[1] = 0;
      iVar6 = (int)(char)-(bVar1 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_30 + iVar6 + 8);
      uVar5 = *(uint *)((int)local_30 + iVar6 + 4);
      uVar4 = *(int *)((int)local_30 + iVar6 + 0xc) << (bVar1 & 0x1f) |
              uVar3 >> 0x20 - (bVar1 & 0x1f);
      uVar3 = uVar3 << (bVar1 & 0x1f) | uVar5 >> 0x20 - (bVar1 & 0x1f);
      uVar5 = uVar5 << (bVar1 & 0x1f) | *(uint *)((int)local_30 + iVar6) >> 0x20 - (bVar1 & 0x1f);
      local_30[0] = *(uint *)((int)local_30 + iVar6) << (bVar1 & 0x1f);
      goto LAB_0042feea;
    }
    local_30[0] = local_30[0] >> (9 - bVar1 & 0xf);
  }
  uVar5 = 0;
  uVar3 = 0;
  uVar4 = 0;
LAB_0042feea:
  *(uint *)param_1 = local_30[0];
  *(uint *)((int)param_1 + 4) = uVar5;
  *(uint *)((int)param_1 + 8) = uVar3;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

