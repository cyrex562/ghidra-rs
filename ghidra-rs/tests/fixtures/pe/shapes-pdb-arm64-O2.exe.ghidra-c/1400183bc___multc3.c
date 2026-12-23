
undefined1
__multc3(compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_3,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_4,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_5)

{
  undefined1 uVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x6;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x7;
  bool bVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x8;
  ulonglong uVar5;
  ulonglong uVar6;
  ulong64 *puVar7;
  undefined8 *puVar8;
  ulong64 *puVar9;
  ulong64 *puVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar16;
  compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *local_a8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a0;
  ulong64 local_98;
  ulong64 local_90;
  ulong64 local_88;
  ulong64 uStack_80;
  ulong64 uStack_78;
  ulong64 auStack_70 [2];
  
  cVar11 = __multf3(&param_1->real,param_2);
  cVar12 = __multf3(param_3,param_4);
  cVar13 = __multf3(&param_1->real,param_2);
  cVar14 = __multf3(param_3,param_4);
  cVar15 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.hi);
  cVar16 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
  cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
  cVar3 = eq;
  if ((cVar2 == eq) ||
     (cVar3 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi), cVar3 == eq)) {
LAB_140018878:
    uVar1 = (undefined1)cVar3;
    puVar7 = &uStack_80;
    puVar9 = &uStack_78;
    puVar10 = auStack_70;
  }
  else {
    uVar5 = (ulonglong)param_4 & 0x7fffffffffffffff ^ 0x7fff000000000000;
    if (param_1 == (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)0x0 &&
        ((ulonglong)param_2 & 0x7fffffffffffffff) == 0x7fff000000000000) {
      puVar8 = &DAT_1400267f8;
      uVar6 = 0x3fff000000000000;
      if (param_3 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar5 != 0) {
        uVar6 = 0;
      }
LAB_140018558:
      local_a8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)*puVar8;
      param_2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((ulonglong)param_2 & 0x8000000000000000 | puVar8[1] & 0x7fffffffffffffff);
      param_4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                (uVar6 | (ulonglong)param_4 & 0x8000000000000000);
      cVar3 = __cmptf2(param_5,in_x5);
      if (cVar3 != eq) {
        param_5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        in_x5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)in_x5 & 0x8000000000000000);
      }
      cVar3 = __cmptf2(in_x6,in_x7);
      local_a0 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      if (cVar3 != eq) {
        in_x6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        in_x7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)in_x7 & 0x8000000000000000);
      }
      bVar4 = true;
    }
    else {
      if (param_3 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar5 == 0) {
        uVar6 = 0x3fff000000000000;
        puVar8 = &DAT_1400267d8;
        goto LAB_140018558;
      }
      bVar4 = false;
      local_a8 = param_1;
      local_a0 = param_3;
    }
    if ((param_5 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
         ((ulonglong)in_x5 & 0x7fffffffffffffff) == 0x7fff000000000000) ||
       (in_x6 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        ((ulonglong)in_x7 & 0x7fffffffffffffff) == 0x7fff000000000000)) {
      cVar3 = __cmptf2(&local_a8->real,param_2);
      if (cVar3 != eq) {
        local_a8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)0x0;
        param_2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)param_2 & 0x8000000000000000);
      }
      cVar3 = __cmptf2(local_a0,param_4);
      if (cVar3 != eq) {
        local_a0 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        param_4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)param_4 & 0x8000000000000000);
      }
    }
    else if (!bVar4) {
      if (((((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo !=
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
             ((ulonglong)cVar11.hi & 0x7fffffffffffffff) != 0x7fff000000000000) &&
           (cVar12.lo != 0 || (cVar12.hi & 0x7fffffffffffffff) != 0x7fff000000000000)) &&
          ((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo !=
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
           ((ulonglong)cVar13.hi & 0x7fffffffffffffff) != 0x7fff000000000000)) &&
         (cVar14.lo != 0 || (cVar14.hi & 0x7fffffffffffffff) != 0x7fff000000000000))
      goto LAB_140018878;
      cVar3 = __cmptf2(&local_a8->real,param_2);
      if (cVar3 != eq) {
        local_a8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)0x0;
        param_2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)param_2 & 0x8000000000000000);
      }
      cVar3 = __cmptf2(local_a0,param_4);
      if (cVar3 != eq) {
        local_a0 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        param_4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)param_4 & 0x8000000000000000);
      }
      __cmptf2(param_5,in_x5);
      __cmptf2(in_x6,in_x7);
    }
    cVar16 = __multf3(&local_a8->real,param_2);
    __multf3(local_a0,param_4);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
    cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff000000000000);
    cVar16 = __multf3(&local_a8->real,param_2);
    __multf3(local_a0,param_4);
    __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
    cVar16 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff000000000000);
    uVar1 = (undefined1)cVar16.lo;
    puVar7 = &local_98;
    puVar9 = &local_90;
    puVar10 = &local_88;
  }
  *puVar7 = cVar16.hi;
  *puVar10 = cVar15.hi;
  *puVar9 = cVar16.lo;
  *in_x8 = cVar15;
  in_x8[1] = cVar16;
  return uVar1;
}

