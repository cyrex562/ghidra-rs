
undefined1 sinx(float10 *param_1,float10 *param_2,float10 *param_3,int param_4)

{
  float10 *pfVar1;
  ushort uVar2;
  <NoType> <Var3;
  compiler_rt_f80__struct_2_Abi *pcVar4;
  compiler_rt_f80__struct_2_Abi *pcVar5;
  compiler_rt_f80__struct_2_Abi *pcVar6;
  compiler_rt_f80__struct_2_Abi *pcVar7;
  int in_w4;
  compiler_rt_f80__struct_2_Abi cVar8;
  compiler_rt_f80__struct_2_Abi cVar9;
  float10 *local_90;
  ushort local_88;
  float10 *local_80;
  ushort local_78;
  float10 *local_70;
  ushort local_68;
  
  cVar8 = __mulxf3(*(compiler_rt_f80__struct_2_Abi **)param_2,
                   *(compiler_rt_f80__struct_2_Abi **)((longlong)param_2 + 8));
  pcVar6 = cVar8._8_8_;
  pcVar4 = (compiler_rt_f80__struct_2_Abi *)cVar8.mantissa;
  cVar8 = __mulxf3(pcVar4,pcVar6);
  pcVar7 = cVar8._8_8_;
  pcVar5 = (compiler_rt_f80__struct_2_Abi *)cVar8.mantissa;
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_90 = (float10 *)0xd72175e8d9700000;
  local_88 = 0xbfd6;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0x3fde;
  local_90 = (float10 *)0xb09215c8121da800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0xbfe5;
  local_90 = (float10 *)0xd7322b278b656800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0x3fec;
  local_90 = (float10 *)0xb8ef1d2aab07b800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0xbff2;
  local_90 = (float10 *)0xd00d00d00cfc0800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar4,pcVar6);
  local_80 = (float10 *)cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_90 = (float10 *)0x8888888888888800;
  local_88 = 0x3ff8;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  if (in_w4 == 0) {
    cVar8 = __mulxf3(pcVar4,pcVar6);
    local_80 = (float10 *)cVar8.mantissa;
    local_78 = cVar8.exponent;
    local_90 = (float10 *)0xaaaaaaaaaaaaaaab;
    local_88 = 0xbffc;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar8 = __mulxf3(pcVar5,pcVar7);
    local_80 = (float10 *)cVar8.mantissa;
    local_90 = *(float10 **)param_2;
    local_78 = cVar8.exponent;
    local_88 = (ushort)*(undefined8 *)((longlong)param_2 + 8);
  }
  else {
    cVar8 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                     (compiler_rt_f80__struct_2_Abi *)0x3ffe);
    cVar9 = __mulxf3(pcVar5,pcVar7);
    local_80 = (float10 *)cVar9.mantissa;
    local_78 = cVar9.exponent ^ 0x8000;
    local_88 = cVar8.exponent;
    local_90 = (float10 *)cVar8.mantissa;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar8 = __mulxf3(pcVar4,pcVar6);
    local_90 = (float10 *)cVar8.mantissa;
    local_78 = (ushort)param_4 ^ 0x8000;
    local_88 = cVar8.exponent;
    local_80 = param_3;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar2 = local_68;
    pfVar1 = local_70;
    cVar8 = __mulxf3(pcVar5,pcVar7);
    local_80 = (float10 *)cVar8.mantissa;
    local_88 = uVar2;
    local_78 = cVar8.exponent ^ 0x8000;
    local_90 = pfVar1;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_90 = *(float10 **)param_2;
    local_78 = local_68 ^ 0x8000;
    local_88 = (ushort)*(undefined8 *)((longlong)param_2 + 8);
    local_80 = local_70;
  }
  <Var3 = add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  *(float10 **)param_1 = local_70;
  *(ulonglong *)((longlong)param_1 + 8) = (ulonglong)local_68;
  return <Var3;
}

