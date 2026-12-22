
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* main */

uint __cdecl main(int param_1)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  uint uVar25;
  int iVar26;
  undefined4 uVar27;
  float10 fVar28;
  float10 fVar29;
  float10 fVar30;
  float10 fVar31;
  double dVar32;
  undefined4 uStack_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  undefined4 uStack_5c;
  double dStack_58;
  double dStack_50;
  double dStack_48;
  double dStack_40;
  undefined1 auStack_34 [36];
  
  ___main();
  uStack_5c = 3;
  uStack_60 = 4;
  uStack_64 = 0;
  uStack_68 = 0;
  iVar2 = rect_area();
  rect_grow(&uStack_68,param_1);
  iVar3 = rect_area();
  fVar28 = (float10)catalog_total();
  dStack_40 = (double)fVar28;
  iVar4 = catalog_find();
  iVar5 = count_chars(0x124,0x73);
  copy_upper(auStack_34,0x130);
  iVar6 = str_hash();
  iVar7 = flags_bump();
  iVar8 = sum_all(4,1,2,3,param_1);
  iVar9 = find_pair(0x10c,5,0x19);
  iVar10 = goto_retry();
  iVar11 = dispatch(param_1 % 3,6,7);
  if (-3 < param_1) {
    iVar26 = param_1 + 2;
    iVar24 = 0;
    if (iVar26 < 1) {
      iVar26 = 0;
    }
    uVar27 = 0;
    do {
      uVar27 = list_push(uVar27,iVar24 * iVar24);
      iVar24 = iVar24 + 1;
    } while (iVar26 + 1 != iVar24);
  }
  iVar26 = nested_switch(param_1,1);
  iVar24 = flags_pack(1,5,param_1);
  iVar12 = float_to_int_clamped(_DAT_000000b0 * (double)param_1);
  fVar29 = (float10)poly((double)param_1);
  dStack_48 = (double)fVar29;
  fVar29 = (float10)scale_f(0x3fc00000,param_1);
  fVar30 = (float10)lerp(0,0x3ff00000,0,0x40140000,0,0x3fd00000);
  dStack_58 = (double)fVar30;
  fVar31 = (float10)union_float_bits();
  iVar13 = union_swap();
  iVar14 = point_dist2(param_1,2,5,param_1 + 1);
  dStack_50 = (double)fVar29;
  dVar32 = (double)fVar30 + dStack_50 + dStack_48;
  iVar15 = list_sum();
  list_free();
  iVar16 = fib();
  uVar1 = DAT_0000210c;
  uVar27 = _g_big;
  iVar17 = mul64(_g_big,DAT_0000210c,param_1,param_1 >> 0x1f);
  iVar18 = div64(uVar27,uVar1,param_1,param_1 >> 0x1f);
  iVar19 = mod64(uVar27,uVar1,1000,0);
  iVar20 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar21 = next_id();
  iVar22 = next_id();
  iVar23 = table_lookup();
  uVar25 = iVar8 + iVar9 + iVar10 + iVar11 + iVar26 + iVar24 + iVar12 +
           iVar3 + iVar2 + iVar4 + iVar5 + iVar6 + iVar7 + (int)fVar28 + iVar13 + iVar14 +
           (int)fVar31 + iVar15 + iVar16 + iVar20 + iVar21 + iVar19 + iVar18 + iVar17 + iVar22 +
           iVar23 + (int)dVar32 + __g_counter;
  log_value(0x137,uVar25);
  return uVar25 & 0xff;
}

