
undefined1 cosx(float10 *param_1,float10 *param_2,float10 *param_3)

{
  ushort uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  ushort uVar4;
  <NoType> <Var5;
  compiler_rt_f80__struct_2_Abi *pcVar6;
  compiler_rt_f80__struct_2_Abi *pcVar7;
  compiler_rt_f80__struct_2_Abi cVar8;
  compiler_rt_f80__struct_2_Abi cVar9;
  ulong64 local_90;
  ushort local_88;
  ulong64 local_80;
  ushort local_78;
  undefined8 local_70;
  ushort local_68;
  
  cVar8 = __mulxf3(*(compiler_rt_f80__struct_2_Abi **)param_2,
                   *(compiler_rt_f80__struct_2_Abi **)((longlong)param_2 + 8));
  pcVar7 = cVar8._8_8_;
  pcVar6 = (compiler_rt_f80__struct_2_Abi *)cVar8.mantissa;
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0xbfda;
  local_90 = 0xc9c9a095e8a94800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0x3fe2;
  local_90 = 0x8f76c65576678800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0xbfe9;
  local_90 = 0x93f27dbb01791000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0x3fef;
  local_90 = 0xd00d00d00c711000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_88 = 0xbff5;
  local_90 = 0xb60b60b60b608000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar8 = __mulxf3(pcVar6,pcVar7);
  local_80 = cVar8.mantissa;
  local_78 = cVar8.exponent;
  local_90 = 0xaaaaaaaaaaaaaa9b;
  local_88 = 0x3ffa;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  __mulxf3(pcVar6,pcVar7);
  cVar8 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                   (compiler_rt_f80__struct_2_Abi *)0x3ffe);
  uVar1 = cVar8.exponent ^ 0x8000;
  local_90 = 0x8000000000000000;
  local_88 = 0x3fff;
  local_80 = cVar8.mantissa;
  local_78 = uVar1;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar4 = local_68;
  uVar2 = local_70;
  local_90 = 0x8000000000000000;
  local_78 = local_68 ^ 0x8000;
  local_88 = 0x3fff;
  local_80 = local_70;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  local_90 = local_70;
  local_88 = local_68;
  local_80 = cVar8.mantissa;
  local_78 = uVar1;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar1 = local_68;
  uVar3 = local_70;
  cVar8 = __mulxf3(pcVar6,pcVar7);
  cVar9 = __mulxf3(*(compiler_rt_f80__struct_2_Abi **)param_2,
                   *(compiler_rt_f80__struct_2_Abi **)((longlong)param_2 + 8));
  local_80 = cVar9.mantissa;
  local_78 = cVar9.exponent ^ 0x8000;
  local_88 = cVar8.exponent;
  local_90 = cVar8.mantissa;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  local_90 = uVar3;
  local_88 = uVar1;
  local_80 = local_70;
  local_78 = local_68;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  local_90 = uVar2;
  local_88 = uVar4;
  local_80 = local_70;
  local_78 = local_68;
  <Var5 = add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  *(undefined8 *)param_1 = local_70;
  *(ulonglong *)((longlong)param_1 + 8) = (ulonglong)local_68;
  return <Var5;
}

