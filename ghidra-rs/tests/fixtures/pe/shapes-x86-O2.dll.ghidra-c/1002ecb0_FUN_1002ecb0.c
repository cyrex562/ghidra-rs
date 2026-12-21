
void __cdecl FUN_1002ecb0(uint *param_1,uint param_2,undefined4 param_3,short param_4)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint local_60 [20];
  
  uVar2 = (int)param_4 & 0x7fff;
  if (uVar2 < 0x3fff || ((int)param_4 & 0x80000000U) != 0) {
    uVar5 = 0;
    uVar6 = 0;
    uVar2 = 0;
    uVar3 = 0;
  }
  else if (uVar2 - 0x407f < 0xffffff80) {
    uVar5 = 0xffffffff;
    uVar6 = 0xffffffff;
    uVar2 = 0xffffffff;
    uVar3 = 0xffffffff;
  }
  else if (uVar2 < 0x403e) {
    local_60[0] = param_2;
    local_60[1] = param_3;
    local_60[3] = 0;
    local_60[2] = 0;
    bVar1 = 0x3e - (char)param_4;
    local_60[4] = 0;
    local_60[5] = 0;
    local_60[6] = 0;
    local_60[7] = 0;
    uVar4 = (uint)(bVar1 >> 3 & 0xc);
    uVar2 = *(uint *)((int)local_60 + uVar4 + 8);
    uVar5 = *(uint *)((int)local_60 + uVar4 + 4);
    uVar6 = uVar5 >> (bVar1 & 0x1f) | uVar2 << 0x20 - (bVar1 & 0x1f);
    uVar5 = *(uint *)((int)local_60 + uVar4) >> (bVar1 & 0x1f) | uVar5 << 0x20 - (bVar1 & 0x1f);
    uVar3 = 0;
    uVar2 = (uVar2 >> (bVar1 & 0x1f) |
            *(int *)((int)local_60 + uVar4 + 0xc) << 0x20 - (bVar1 & 0x1f)) & 0xffff;
  }
  else {
    bVar1 = (char)param_4 + 0x42;
    local_60[0xc] = param_2;
    local_60[0xd] = param_3;
    local_60[0xf] = 0;
    local_60[0xe] = 0;
    local_60[8] = 0;
    local_60[9] = 0;
    local_60[10] = 0;
    local_60[0xb] = 0;
    iVar7 = (int)(char)-(bVar1 >> 3 & 0xc);
    uVar2 = *(uint *)((int)local_60 + iVar7 + 0x38);
    uVar5 = *(uint *)((int)local_60 + iVar7 + 0x30);
    uVar6 = *(uint *)((int)local_60 + iVar7 + 0x34);
    uVar3 = *(int *)((int)local_60 + iVar7 + 0x3c) << (bVar1 & 0x1f) |
            uVar2 >> 0x20 - (bVar1 & 0x1f);
    uVar2 = uVar2 << (bVar1 & 0x1f) | uVar6 >> 0x20 - (bVar1 & 0x1f);
    uVar6 = uVar6 << (bVar1 & 0x1f) | uVar5 >> 0x20 - (bVar1 & 0x1f);
    uVar5 = uVar5 << (bVar1 & 0x1f);
  }
  *param_1 = uVar5;
  param_1[1] = uVar6;
  param_1[2] = uVar2;
  param_1[3] = uVar3;
  return;
}

