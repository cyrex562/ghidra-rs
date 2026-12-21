
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(int param_1,int param_2)

{
  int iVar1;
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
  undefined4 *puVar24;
  uint uVar25;
  undefined4 uVar26;
  int iVar27;
  float fVar28;
  double in_f0_1;
  double dVar29;
  double dVar30;
  float fVar31;
  double dVar32;
  undefined4 uVar33;
  undefined4 uVar34;
  undefined1 auStack_7c [32];
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  
  local_58 = 0;
  local_4c = 3;
  local_50 = 4;
  local_54 = 0;
  local_5c = 0x35;
  iVar2 = rect_area();
  rect_grow(&local_58,param_1);
  iVar3 = rect_area(&local_58);
  catalog_total();
  if (param_1 < 2) {
    puVar24 = &__str_1;
  }
  else {
    puVar24 = *(undefined4 **)(param_2 + 4);
  }
  iVar4 = catalog_find(puVar24);
  iVar5 = count_chars("mississippi",0x73);
  copy_upper(auStack_7c,"shapes");
  iVar6 = str_hash(auStack_7c);
  iVar7 = flags_bump(&local_5c);
  iVar8 = sum_all(4,1,2,3,param_1);
  iVar9 = find_pair(&DAT_000111e0,5,0x19);
  iVar18 = param_1 >> 0x1f;
  iVar11 = param_1 / 3 + iVar18;
  iVar10 = goto_retry(param_1 * 0x14);
  iVar11 = dispatch(param_1 + (iVar11 - (iVar11 >> 0x1f)) * -3,6,7);
  uVar26 = 0;
  if (-3 < param_1) {
    iVar1 = param_1 + 2;
    uVar26 = 0;
    if (iVar1 < 1) {
      iVar1 = 0;
    }
    iVar27 = 0;
    do {
      uVar26 = list_push(uVar26,iVar27 * iVar27);
      iVar27 = iVar27 + 1;
    } while (iVar1 + 1 != iVar27);
  }
  iVar1 = nested_switch(param_1,1);
  iVar27 = flags_pack(1,5,param_1);
  dVar29 = 400.5;
  dVar30 = (double)param_1;
  iVar12 = float_to_int_clamped(dVar30 * 400.5);
  poly(dVar30);
  dVar30 = dVar29;
  scale_f(0x3fc00000);
  fVar31 = SUB84(dVar29,0);
  uVar34 = 0x3fd00000;
  uVar33 = 0;
  lerp(0x3ff0000000000000,0x4014000000000000);
  dVar32 = dVar29;
  union_float_bits(0x3f800000);
  fVar28 = SUB84(dVar29,0);
  iVar13 = union_swap(0x11223344);
  iVar14 = point_dist2(param_1,2,5,param_1 + 1,uVar33,uVar34);
  iVar15 = list_sum(uVar26);
  list_free(uVar26);
  iVar16 = fib(param_1 + 8);
  uVar33 = _DAT_0001120c;
  uVar26 = g_big;
  iVar17 = mul64(g_big,_DAT_0001120c,param_1,iVar18);
  iVar18 = div64(uVar26,uVar33,param_1,iVar18);
  iVar19 = mod64(uVar26,uVar33,1000,0);
  iVar20 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar21 = next_id();
  iVar22 = next_id();
  iVar23 = table_lookup(param_1);
  uVar25 = iVar3 + iVar2 + (int)in_f0_1 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 +
           iVar11 + iVar1 + iVar27 + iVar12 + (int)fVar28 + iVar13 + iVar14 +
           (int)(dVar30 + dVar32 + (double)fVar31) + iVar15 + iVar16 + iVar20 + iVar21 +
           iVar18 + iVar17 + iVar19 + iVar22 + iVar23 + g_counter;
  log_value("total",uVar25);
  return uVar25 & 0xff;
}

