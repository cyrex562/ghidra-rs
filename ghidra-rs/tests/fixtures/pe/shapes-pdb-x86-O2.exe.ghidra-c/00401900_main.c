
int __cdecl main(int param_1,char **param_2)

{
  point pVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  node *pnVar25;
  long64 lVar26;
  long64 lVar27;
  ulong64 uVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  point pVar32;
  flags local_78;
  float10 local_74;
  rect local_68;
  double local_58;
  double local_50;
  double local_48;
  double local_40;
  char local_34 [36];
  
  __main();
  local_68.hi.y = 3;
  local_68.hi.x = 4;
  local_68.lo.y = 0;
  local_68.lo.x = 0;
  local_78 = (flags)0x35;
  iVar4 = rect_area((rect *)&DAT_004370fc);
  rect_grow(&local_68,param_1);
  iVar5 = rect_area(&local_68);
  dVar30 = catalog_total();
  pcVar6 = "nut";
  if (1 < param_1) {
    pcVar6 = param_2[1];
  }
  local_40 = dVar30;
  iVar7 = catalog_find(pcVar6);
  iVar8 = count_chars("mississippi",'s');
  copy_upper(local_34,"shapes");
  iVar9 = str_hash(local_34);
  iVar10 = flags_bump(&local_78);
  iVar11 = sum_all(4);
  iVar12 = find_pair((int *)&DAT_0043710c,5,0x19);
  iVar13 = goto_retry(param_1 * 0x14);
  iVar14 = dispatch(param_1 % 3,6,7);
  pnVar25 = (node *)0x0;
  if (-3 < param_1) {
    iVar24 = param_1 + 2;
    iVar23 = 0;
    if (iVar24 < 1) {
      iVar24 = 0;
    }
    pnVar25 = (node *)0x0;
    do {
      pnVar25 = list_push(pnVar25,iVar23 * iVar23);
      iVar23 = iVar23 + 1;
    } while (iVar24 + 1 != iVar23);
  }
  iVar24 = nested_switch(param_1,1);
  uVar15 = flags_pack(1,5,param_1);
  iVar23 = float_to_int_clamped((double)param_1 * 400.5);
  local_48 = poly((double)param_1);
  fVar29 = scale_f(1.5,param_1);
  local_74 = (float10)fVar29;
  dVar31 = lerp(1.0,5.0,0.25);
  local_58 = dVar31;
  fVar29 = union_float_bits(0x3f800000);
  uVar16 = union_swap(0x11223344);
  pVar32.y = param_1 + 1;
  pVar32.x = 5;
  pVar1.y = 2;
  pVar1.x = param_1;
  iVar17 = point_dist2(pVar1,pVar32);
  local_50 = (double)local_74;
  dVar31 = dVar31 + local_50 + local_48;
  iVar18 = list_sum(pnVar25);
  local_74 = (float10)CONCAT64(local_74._4_6_,iVar18);
  list_free(pnVar25);
  iVar18 = fib(param_1 + 8);
  uVar3 = g_big._4_4_;
  uVar2 = (undefined4)g_big;
  lVar26 = mul64(CONCAT44(g_big._4_4_,(undefined4)g_big),(longlong)param_1);
  lVar27 = div64(CONCAT44(uVar3,uVar2),(longlong)param_1);
  uVar28 = mod64(CONCAT44(uVar3,uVar2),1000);
  iVar19 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar20 = next_id();
  iVar21 = next_id();
  iVar22 = table_lookup(param_1);
  uVar15 = iVar11 + iVar12 + iVar13 + iVar14 + iVar24 + uVar15 + iVar23 +
           iVar5 + iVar4 + iVar7 + iVar8 + iVar9 + iVar10 + (int)dVar30 + uVar16 + iVar17 +
           (int)fVar29 + local_74._0_4_ + iVar18 + iVar19 + iVar20 +
           (int)uVar28 + (int)lVar27 + (int)lVar26 + iVar21 + iVar22 + (int)dVar31 + g_counter;
  log_value("total",uVar15);
  return uVar15 & 0xff;
}

