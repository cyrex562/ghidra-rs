
/* WARNING: Removing unreachable block (ram,0x0046e8cc) */
/* WARNING: Removing unreachable block (ram,0x0046e7a4) */
/* WARNING: Removing unreachable block (ram,0x0046e984) */
/* WARNING: Removing unreachable block (ram,0x0046e83c) */

undefined8 *
__powixf2(undefined8 *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4,
         ulonglong param_5,ulonglong param_6)

{
  uint uVar1;
  undefined2 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 *puVar7;
  undefined2 *puVar8;
  undefined2 *puVar9;
  undefined8 uVar10;
  undefined1 uVar11;
  undefined1 uVar12;
  undefined1 *puVar13;
  undefined2 *puVar14;
  ulonglong uVar15;
  undefined1 *puVar16;
  undefined2 *puVar17;
  ulonglong local_res797;
  ulonglong local_res79f;
  undefined8 local_res7af;
  undefined2 local_res7b7;
  undefined1 local_res7b9;
  undefined1 local_res7ba;
  undefined1 local_res7bb;
  byte local_res7bc;
  byte local_res7bd;
  undefined1 local_res7be;
  undefined8 local_res7bf;
  ushort local_res7c7;
  undefined1 local_res7c9;
  undefined1 local_res7ca;
  undefined1 local_res7cb;
  undefined1 local_res7cc;
  byte local_res7cd;
  byte local_res7ce;
  undefined8 local_res7cf;
  undefined2 local_res7d7;
  byte local_res7d9;
  byte local_res7da;
  undefined1 local_res7db;
  byte local_res7dc;
  byte local_res7dd;
  undefined1 local_res7de;
  undefined1 uStackX_7e0;
  undefined2 uStackX_7e1;
  undefined2 uStackX_7e3;
  undefined2 uStackX_7e5;
  undefined2 auStackX_7e7 [8];
  undefined2 local_res7f7 [106];
  uint in_stack_000008cb;
  
  uVar11 = 0;
  uVar12 = 0;
  uVar2 = 0x3fff;
  uVar10 = 0x8000000000000000;
  uVar15 = param_3;
  uVar1 = in_stack_000008cb;
  uVar3 = 0;
  uVar4 = 0;
  uVar5 = 0;
  uVar6 = 0;
  while( true ) {
    if ((uVar1 & 1) != 0) {
      __mulxf3(&local_res7cf,uVar10,uVar2,local_res79f,local_res797,uVar12,param_6,uVar15,uVar11,
               param_2,param_3,uVar3,uVar4,uVar5,uVar6,param_4,param_5);
      local_res79f = (ulonglong)local_res7d9;
      local_res797 = (ulonglong)local_res7da;
      param_6 = (ulonglong)local_res7dc;
      uVar15 = (ulonglong)local_res7dd;
      uVar10 = local_res7cf;
      uVar12 = local_res7db;
      uVar11 = local_res7de;
      uVar2 = local_res7d7;
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = (int)uVar1 / 2;
    __mulxf3(&local_res7bf,param_2,param_3,uVar3,uVar4,uVar5,uVar6,param_4,param_5,param_2,param_3,
             uVar3,uVar4,uVar5,uVar6,param_4,param_5);
    param_3 = (ulonglong)local_res7c7;
    param_4 = (ulonglong)local_res7cd;
    param_5 = (ulonglong)local_res7ce;
    param_2 = local_res7bf;
    uVar3 = local_res7c9;
    uVar4 = local_res7ca;
    uVar5 = local_res7cb;
    uVar6 = local_res7cc;
  }
  if ((int)in_stack_000008cb < 0) {
    __divxf3(&local_res7af,0x8000000000000000,0x3fff);
    param_6 = (ulonglong)local_res7bc;
    uVar15 = (ulonglong)local_res7bd;
    puVar13 = &uStackX_7e0;
    puVar14 = &uStackX_7e1;
    puVar16 = (undefined1 *)((longlong)&uStackX_7e1 + 1);
    puVar17 = &uStackX_7e3;
    puVar7 = (undefined1 *)((longlong)&uStackX_7e3 + 1);
    puVar8 = &uStackX_7e5;
    puVar9 = auStackX_7e7;
  }
  else {
    puVar13 = (undefined1 *)((longlong)auStackX_7e7 + 9);
    puVar14 = auStackX_7e7 + 5;
    puVar16 = (undefined1 *)((longlong)auStackX_7e7 + 0xb);
    puVar17 = auStackX_7e7 + 6;
    puVar7 = (undefined1 *)((longlong)auStackX_7e7 + 0xd);
    puVar8 = auStackX_7e7 + 7;
    puVar9 = local_res7f7;
    local_res7b9 = (undefined1)local_res79f;
    local_res7ba = (undefined1)local_res797;
    local_res7af = uVar10;
    local_res7b7 = uVar2;
    local_res7bb = uVar12;
    local_res7be = uVar11;
  }
  *puVar9 = local_res7b7;
  *(undefined1 *)puVar8 = local_res7b9;
  *puVar7 = local_res7ba;
  *(undefined1 *)puVar17 = local_res7bb;
  *puVar16 = (char)param_6;
  *(char *)puVar14 = (char)uVar15;
  *puVar13 = local_res7be;
  *(undefined2 *)(param_1 + 1) = local_res7b7;
  *param_1 = local_res7af;
  return param_1;
}

