
undefined1 __cdecl __fixunstfti(ulong128 *param_1,float16 param_2)

{
  byte bVar1;
  int iVar2;
  char cVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_00000020;
  uint local_60 [20];
  
  uVar4 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar4 < 0x3fff || (int)in_stack_00000020 < 0) {
    uVar7 = 0;
    uVar5 = 0;
    uVar8 = 0;
    uVar4 = 0;
  }
  else if (uVar4 - 0x407f < 0xffffff80) {
    uVar7 = 0xffffffff;
    uVar5 = 0xffffffff;
    uVar8 = 0xffffffff;
    uVar4 = 0xffffffff;
  }
  else {
    local_60[0xf] = in_stack_00000020 & 0xffff | 0x10000;
    cVar3 = (char)(in_stack_00000020 >> 0x10);
    if (uVar4 < 0x406f) {
      local_60[3] = local_60[0xf];
      local_60[0] = param_2._8_4_;
      local_60[1] = param_2._12_4_;
      bVar1 = 0x6f - cVar3;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar6 = CONCAT11(bVar1,bVar1 >> 3) & 0xc;
      uVar5 = *(uint *)((int)local_60 + uVar6 + 8);
      uVar4 = *(uint *)((int)local_60 + uVar6 + 0xc);
      uVar8 = uVar5 >> (bVar1 & 0x1f) | uVar4 << 0x20 - (bVar1 & 0x1f);
      uVar7 = *(uint *)((int)local_60 + uVar6 + 4);
      uVar5 = uVar7 >> (bVar1 & 0x1f) | uVar5 << 0x20 - (bVar1 & 0x1f);
      uVar4 = uVar4 >> (bVar1 & 0x1f);
      uVar7 = *(uint *)((int)local_60 + uVar6) >> (bVar1 & 0x1f) | uVar7 << 0x20 - (bVar1 & 0x1f);
    }
    else {
      bVar1 = cVar3 + 0x11;
      local_60[0xc] = param_2._8_4_;
      local_60[0xd] = param_2._12_4_;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      iVar2 = (int)(char)-(bVar1 >> 3 & 0xc);
      uVar5 = *(uint *)((int)local_60 + iVar2 + 0x38);
      uVar7 = *(uint *)((int)local_60 + iVar2 + 0x30);
      uVar6 = *(uint *)((int)local_60 + iVar2 + 0x34);
      uVar4 = *(int *)((int)local_60 + iVar2 + 0x3c) << (bVar1 & 0x1f) |
              uVar5 >> 0x20 - (bVar1 & 0x1f);
      uVar8 = uVar5 << (bVar1 & 0x1f) | uVar6 >> 0x20 - (bVar1 & 0x1f);
      uVar5 = uVar6 << (bVar1 & 0x1f) | uVar7 >> 0x20 - (bVar1 & 0x1f);
      uVar7 = uVar7 << (bVar1 & 0x1f);
    }
  }
  *(uint *)param_1 = uVar7;
  *(uint *)((int)param_1 + 4) = uVar5;
  *(uint *)((int)param_1 + 8) = uVar8;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

