
undefined1 __cdecl sincosq(float16 *param_1,float16 *param_2,float16 *param_3)

{
  undefined1 uVar1;
  uint uVar2;
  float16 *pfVar3;
  compiler_rt_comparef_Order cVar4;
  int in_R9D;
  undefined4 extraout_XMM0_Da;
  undefined4 uVar5;
  undefined4 extraout_XMM0_Da_00;
  undefined4 extraout_XMM0_Da_01;
  undefined4 extraout_XMM0_Da_02;
  undefined4 extraout_XMM0_Da_03;
  undefined4 extraout_XMM0_Da_04;
  undefined4 extraout_XMM0_Db;
  undefined4 uVar6;
  undefined4 extraout_XMM0_Db_00;
  undefined4 extraout_XMM0_Db_01;
  undefined4 extraout_XMM0_Db_02;
  undefined4 extraout_XMM0_Db_03;
  undefined4 extraout_XMM0_Db_04;
  undefined4 extraout_XMM0_Dc;
  undefined4 uVar7;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dc_03;
  undefined4 extraout_XMM0_Dc_04;
  uint extraout_XMM0_Dd;
  uint extraout_XMM0_Dd_00;
  uint extraout_XMM0_Dd_01;
  uint extraout_XMM0_Dd_02;
  uint extraout_XMM0_Dd_03;
  uint extraout_XMM0_Dd_04;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  uint uVar11;
  uint uVar12;
  ushort uStack_19a;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  float16 local_168;
  undefined8 local_158;
  undefined8 uStack_150;
  float16 local_148;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined4 local_128;
  undefined4 uStack_124;
  undefined4 uStack_120;
  uint uStack_11c;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 uStack_100;
  uint uStack_fc;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  uint uStack_dc;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  uint uStack_8c;
  float16 local_88;
  undefined8 local_78;
  undefined8 uStack_70;
  float16 *local_68;
  float16 **local_60;
  
  uVar8 = *(undefined4 *)param_1;
  uVar9 = *(undefined4 *)((longlong)param_1 + 4);
  uVar10 = *(undefined4 *)((longlong)param_1 + 8);
  uVar12 = *(uint *)((longlong)param_1 + 0xc);
  uStack_19a = (ushort)(uVar12 >> 0x10);
  if ((uStack_19a & 0x7fff) == 0x7fff) {
    local_a8 = uVar8;
    uStack_a4 = uVar9;
    uStack_a0 = uVar10;
    uStack_9c = uVar12;
    local_98 = uVar8;
    uStack_94 = uVar9;
    uStack_90 = uVar10;
    uStack_8c = uVar12;
    pfVar3 = __subtf3((float16 *)&local_a8,(float16 *)&local_98,param_3);
    uVar1 = SUB81(pfVar3,0);
    uVar5 = extraout_XMM0_Da;
    uVar6 = extraout_XMM0_Db;
    uVar7 = extraout_XMM0_Dc;
    uVar11 = extraout_XMM0_Dd;
    uVar8 = extraout_XMM0_Da;
    uVar9 = extraout_XMM0_Db;
    uVar10 = extraout_XMM0_Dc;
    uVar12 = extraout_XMM0_Dd;
  }
  else {
    uStack_18c = uVar12 & 0x7fffffff;
    local_188 = 0x8469898cc51701b8;
    uStack_180 = 0x3ffe921fb54442d1;
    pfVar3 = param_3;
    local_198 = uVar8;
    uStack_194 = uVar9;
    uStack_190 = uVar10;
    cVar4 = __cmptf2((float16 *)&local_198,(float16 *)&local_188);
    if ((int)cVar4 < 0) {
      if ((uStack_19a & 0x7fff) < 0x3f8f) {
        if ((uVar12 & 0x7fff0000) == 0) {
          local_d8 = 0;
          uStack_d0 = 0x3f87000000000000;
          local_e8 = uVar8;
          uStack_e4 = uVar9;
          uStack_e0 = uVar10;
          uStack_dc = uVar12;
          __multf3((float16 *)&local_e8,(float16 *)&local_d8,pfVar3);
          local_68 = &local_88;
          local_60 = &local_68;
        }
        local_b8 = 0;
        uStack_b0 = 0x3fff000000000000;
        local_c8 = uVar8;
        uStack_c4 = uVar9;
        uStack_c0 = uVar10;
        uStack_bc = uVar12;
        pfVar3 = __addtf3((float16 *)&local_c8,(float16 *)&local_b8,pfVar3);
        uVar1 = SUB81(pfVar3,0);
        uVar5 = extraout_XMM0_Da_00;
        uVar6 = extraout_XMM0_Db_00;
        uVar7 = extraout_XMM0_Dc_00;
        uVar11 = extraout_XMM0_Dd_00;
      }
      else {
        local_118 = 0;
        uStack_110 = 0;
        pfVar3 = (float16 *)0x0;
        local_128 = uVar8;
        uStack_124 = uVar9;
        uStack_120 = uVar10;
        uStack_11c = uVar12;
        sinq((float16 *)&local_128,(float16 *)&local_118,(float16 *)0x0,in_R9D);
        local_f8 = 0;
        uStack_f0 = 0;
        local_108 = uVar8;
        uStack_104 = uVar9;
        uStack_100 = uVar10;
        uStack_fc = uVar12;
        pfVar3 = cosq((float16 *)&local_108,(float16 *)&local_f8,pfVar3);
        uVar1 = SUB81(pfVar3,0);
        uVar5 = extraout_XMM0_Da_04;
        uVar6 = extraout_XMM0_Db_04;
        uVar7 = extraout_XMM0_Dc_04;
        uVar11 = extraout_XMM0_Dd_04;
        uVar8 = extraout_XMM0_Da_03;
        uVar9 = extraout_XMM0_Db_03;
        uVar10 = extraout_XMM0_Dc_03;
        uVar12 = extraout_XMM0_Dd_03;
      }
    }
    else {
      local_178 = uVar8;
      uStack_174 = uVar9;
      uStack_170 = uVar10;
      uStack_16c = uVar12;
      uVar2 = rem_pio2l__func_47((float16 *)&local_178,(float16 (*) [2])&local_88);
      local_158 = local_78;
      uStack_150 = uStack_70;
      pfVar3 = (float16 *)0x1;
      sinq(&local_168,(float16 *)&local_158,(float16 *)0x1,in_R9D);
      local_138 = local_78;
      uStack_130 = uStack_70;
      cosq(&local_148,(float16 *)&local_138,pfVar3);
      uVar1 = 0xa8;
      uVar11 = extraout_XMM0_Dd_02;
      uVar12 = extraout_XMM0_Dd_01;
      switch(uVar2 & 3) {
      case 1:
        uVar11 = extraout_XMM0_Dd_01 ^ 0x80000000;
        uVar12 = extraout_XMM0_Dd_02;
        break;
      case 2:
        uVar12 = extraout_XMM0_Dd_01 ^ 0x80000000;
        uVar11 = extraout_XMM0_Dd_02 ^ 0x80000000;
      case 0:
        uVar5 = extraout_XMM0_Da_02;
        uVar6 = extraout_XMM0_Db_02;
        uVar7 = extraout_XMM0_Dc_02;
        uVar8 = extraout_XMM0_Da_01;
        uVar9 = extraout_XMM0_Db_01;
        uVar10 = extraout_XMM0_Dc_01;
        goto LAB_14000e2fc;
      case 3:
        uVar12 = extraout_XMM0_Dd_02 ^ 0x80000000;
        uVar11 = extraout_XMM0_Dd_01;
      }
      uVar5 = extraout_XMM0_Da_01;
      uVar6 = extraout_XMM0_Db_01;
      uVar7 = extraout_XMM0_Dc_01;
      uVar8 = extraout_XMM0_Da_02;
      uVar9 = extraout_XMM0_Db_02;
      uVar10 = extraout_XMM0_Dc_02;
    }
  }
LAB_14000e2fc:
  *(undefined4 *)param_2 = uVar8;
  *(undefined4 *)((longlong)param_2 + 4) = uVar9;
  *(undefined4 *)((longlong)param_2 + 8) = uVar10;
  *(uint *)((longlong)param_2 + 0xc) = uVar12;
  *(undefined4 *)param_3 = uVar5;
  *(undefined4 *)((longlong)param_3 + 4) = uVar6;
  *(undefined4 *)((longlong)param_3 + 8) = uVar7;
  *(uint *)((longlong)param_3 + 0xc) = uVar11;
  return uVar1;
}

