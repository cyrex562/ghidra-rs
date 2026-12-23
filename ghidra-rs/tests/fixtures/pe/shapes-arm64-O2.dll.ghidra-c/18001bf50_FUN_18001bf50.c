
undefined4 FUN_18001bf50(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  undefined4 uVar2;
  ulonglong *puVar3;
  
  uVar1 = ~(param_2 & 0x7fffffffffffffff);
  puVar3 = &DAT_18002c1e0;
  if (((uVar1 < 0x8001000000000000 && !CARRY8(uVar1 + 0x7fff000000000000,(ulonglong)(param_1 == 0)))
      || (uVar1 = ~(param_4 & 0x7fffffffffffffff),
         uVar1 < 0x8001000000000000 && !CARRY8(uVar1 + 0x7fff000000000000,(ulonglong)(param_3 == 0))
         )) || (puVar3 = &DAT_18002c1e8,
               (param_3 == 0 && param_1 == 0) &&
               ((param_4 & 0x7fffffffffffffff) == 0 && (param_2 & 0x7fffffffffffffff) == 0)))
  goto LAB_18001bfe4;
  if ((longlong)(param_4 & param_2) < 0) {
    if ((longlong)(param_4 - (param_2 + (param_1 > param_3))) < 0 ==
        (SCARRY8(param_4,~param_2) != SCARRY8(param_4 + ~param_2,(ulonglong)(param_1 <= param_3))))
    goto LAB_18001bfc8;
  }
  else if ((longlong)(param_2 - (param_4 + (param_3 > param_1))) < 0 ==
           (SCARRY8(param_2,~param_4) != SCARRY8(param_2 + ~param_4,(ulonglong)(param_3 <= param_1))
           )) {
LAB_18001bfc8:
    puVar3 = &DAT_18002c1e8;
    if (param_1 != param_3 || param_2 != param_4) {
      puVar3 = &DAT_18002c1f8;
    }
    goto LAB_18001bfe4;
  }
  puVar3 = &DAT_18002c1f0;
LAB_18001bfe4:
  uVar2 = (undefined4)*puVar3;
  if ((*puVar3 & 0x100000000) == 0) {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

