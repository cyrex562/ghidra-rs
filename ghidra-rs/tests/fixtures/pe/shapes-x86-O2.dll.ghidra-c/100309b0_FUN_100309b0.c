
void __cdecl FUN_100309b0(uint *param_1,uint param_2,undefined4 param_3,short param_4)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  bool bVar9;
  bool bVar10;
  uint local_60 [20];
  
  uVar6 = (uint)param_4;
  uVar3 = uVar6 & 0x7fff;
  if (uVar3 < 0x3fff) {
    uVar5 = 0;
    uVar7 = 0;
    uVar4 = 0;
    uVar3 = 0;
  }
  else if (uVar3 - 0x407e < 0xffffff81) {
    uVar3 = (uint)((uVar6 & 0x80000000) == 0);
    uVar5 = -uVar3;
    uVar3 = (uint)(uVar3 != 0);
    uVar7 = -uVar3;
    uVar3 = (uint)(uVar3 != 0);
    uVar4 = -uVar3;
    uVar3 = 0x80000000 - (uVar3 != 0);
  }
  else {
    if (uVar3 < 0x403e) {
      local_60[0] = param_2;
      local_60[1] = param_3;
      local_60[3] = 0;
      local_60[2] = 0;
      bVar2 = 0x3e - (char)param_4;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar4 = (uint)(bVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_60 + uVar4 + 4);
      uVar1 = *(uint *)((int)local_60 + uVar4 + 8);
      uVar7 = uVar3 >> (bVar2 & 0x1f) | uVar1 << 0x20 - (bVar2 & 0x1f);
      uVar5 = *(uint *)((int)local_60 + uVar4) >> (bVar2 & 0x1f) | uVar3 << 0x20 - (bVar2 & 0x1f);
      uVar3 = 0;
      uVar4 = (uVar1 >> (bVar2 & 0x1f) |
              *(int *)((int)local_60 + uVar4 + 0xc) << 0x20 - (bVar2 & 0x1f)) & 0xffff;
    }
    else {
      bVar2 = (char)param_4 + 0x42;
      local_60[0xc] = param_2;
      local_60[0xd] = param_3;
      local_60[0xf] = 0;
      local_60[0xe] = 0;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      iVar8 = (int)(char)-(bVar2 >> 3 & 0xc);
      uVar7 = *(uint *)((int)local_60 + iVar8 + 0x38);
      uVar5 = *(uint *)((int)local_60 + iVar8 + 0x30);
      uVar1 = *(uint *)((int)local_60 + iVar8 + 0x34);
      uVar3 = *(int *)((int)local_60 + iVar8 + 0x3c) << (bVar2 & 0x1f) |
              uVar7 >> 0x20 - (bVar2 & 0x1f);
      uVar4 = uVar7 << (bVar2 & 0x1f) | uVar1 >> 0x20 - (bVar2 & 0x1f);
      uVar7 = uVar1 << (bVar2 & 0x1f) | uVar5 >> 0x20 - (bVar2 & 0x1f);
      uVar5 = uVar5 << (bVar2 & 0x1f);
    }
    if ((uVar6 & 0x80000000) != 0) {
      bVar9 = uVar5 != 0;
      uVar5 = -uVar5;
      bVar10 = uVar7 != 0;
      uVar6 = -uVar7;
      uVar7 = uVar6 - bVar9;
      uVar6 = (uint)(bVar10 || uVar6 < bVar9);
      bVar9 = uVar4 != 0;
      uVar1 = -uVar4;
      uVar4 = uVar1 - uVar6;
      uVar3 = -(uint)(bVar9 || uVar1 < uVar6) - uVar3;
    }
  }
  *param_1 = uVar5;
  param_1[1] = uVar7;
  param_1[2] = uVar4;
  param_1[3] = uVar3;
  return;
}

