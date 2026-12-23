
compiler_rt_comparef_Order
__cmptf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  ulonglong uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x3;
  compiler_rt_comparef_Order cVar2;
  ulonglong *puVar3;
  
  uVar1 = ~((ulonglong)param_2 & 0x7fffffffffffffff);
  puVar3 = &DAT_14002c350;
  if (((uVar1 < 0x8001000000000000 &&
        !CARRY8(uVar1 + 0x7fff000000000000,
                (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) ||
      (uVar1 = ~((ulonglong)in_x3 & 0x7fffffffffffffff),
      uVar1 < 0x8001000000000000 &&
      !CARRY8(uVar1 + 0x7fff000000000000,
              (ulonglong)(in_x2 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0)))) ||
     (puVar3 = &DAT_14002c358,
     (in_x2 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
     param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
     (((ulonglong)in_x3 & 0x7fffffffffffffff) == 0 && ((ulonglong)param_2 & 0x7fffffffffffffff) == 0
     ))) goto LAB_14001c29c;
  if ((longlong)((ulonglong)in_x3 & (ulonglong)param_2) < 0) {
    if ((longlong)((longlong)in_x3 - ((longlong)&param_2->lo + (ulonglong)(param_1 > in_x2))) < 0 ==
        (SCARRY8((longlong)in_x3,~(ulonglong)param_2) !=
        SCARRY8((longlong)&in_x3->lo + ~(ulonglong)param_2,(ulonglong)(param_1 <= in_x2))))
    goto LAB_14001c280;
  }
  else if ((longlong)((longlong)param_2 - ((longlong)&in_x3->lo + (ulonglong)(in_x2 > param_1))) < 0
           == (SCARRY8((longlong)param_2,~(ulonglong)in_x3) !=
              SCARRY8((longlong)&param_2->lo + ~(ulonglong)in_x3,(ulonglong)(in_x2 <= param_1)))) {
LAB_14001c280:
    puVar3 = &DAT_14002c358;
    if (param_1 != in_x2 || param_2 != in_x3) {
      puVar3 = &DAT_14002c368;
    }
    goto LAB_14001c29c;
  }
  puVar3 = &DAT_14002c360;
LAB_14001c29c:
  cVar2 = (compiler_rt_comparef_Order)*puVar3;
  if ((*puVar3 & 0x100000000) == 0) {
    cVar2 = gt;
  }
  return cVar2;
}

