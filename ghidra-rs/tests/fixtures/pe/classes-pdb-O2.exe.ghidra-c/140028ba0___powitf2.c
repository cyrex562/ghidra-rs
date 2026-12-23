
float16 * __cdecl __powitf2(float16 *__return_storage_ptr__,float16 *param_1,int param_2)

{
  float16 *pfVar1;
  undefined4 in_register_00000084;
  uint uVar2;
  ulonglong uVar3;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Da_00;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Db_00;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  float16 local_a8;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  undefined4 uStack_7c;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  undefined4 uStack_5c;
  
  uVar8 = *(undefined4 *)__return_storage_ptr__;
  uVar9 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uVar10 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uVar11 = *(undefined4 *)((longlong)__return_storage_ptr__ + 0xc);
  uVar4 = uVar8;
  uVar5 = uVar9;
  uVar6 = uVar10;
  uVar7 = uVar11;
  if (((ulonglong)param_1 & 1) == 0) {
    uVar4 = 0;
    uVar5 = 0;
    uVar6 = 0;
    uVar7 = 0x3fff0000;
  }
  uVar2 = (int)param_1 + 1;
  if (2 < uVar2) {
    uVar3 = (ulonglong)param_1 & 0xffffffff;
    do {
      uVar2 = (int)uVar3 / 2;
      uVar3 = (ulonglong)uVar2;
      local_98 = uVar8;
      uStack_94 = uVar9;
      uStack_90 = uVar10;
      uStack_8c = uVar11;
      local_88 = uVar8;
      uStack_84 = uVar9;
      uStack_80 = uVar10;
      uStack_7c = uVar11;
      __multf3((float16 *)&local_98,(float16 *)&local_88,
               (float16 *)CONCAT44(in_register_00000084,param_2));
      local_b8 = uVar4;
      uStack_b4 = uVar5;
      uStack_b0 = uVar6;
      uStack_ac = uVar7;
      __multf3((float16 *)&local_b8,&local_a8,(float16 *)CONCAT44(in_register_00000084,param_2));
      if ((uVar2 & 1) != 0) {
        uVar4 = extraout_XMM0_Da_00;
        uVar5 = extraout_XMM0_Db_00;
        uVar6 = extraout_XMM0_Dc_00;
        uVar7 = extraout_XMM0_Dd_00;
      }
      uVar2 = uVar2 + 1;
      uVar8 = extraout_XMM0_Da;
      uVar9 = extraout_XMM0_Db;
      uVar10 = extraout_XMM0_Dc;
      uVar11 = extraout_XMM0_Dd;
    } while (2 < uVar2);
  }
  pfVar1 = (float16 *)(ulonglong)uVar2;
  if ((int)param_1 < 0) {
    local_78 = 0;
    uStack_70 = 0x3fff000000000000;
    local_68 = uVar4;
    uStack_64 = uVar5;
    uStack_60 = uVar6;
    uStack_5c = uVar7;
    pfVar1 = __divtf3((float16 *)&local_78,(float16 *)&local_68,
                      (float16 *)CONCAT44(in_register_00000084,param_2));
  }
  return pfVar1;
}

