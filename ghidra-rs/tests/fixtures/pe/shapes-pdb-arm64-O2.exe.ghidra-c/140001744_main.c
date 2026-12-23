
int main(int param_1,char **param_2)

{
  long64 lVar1;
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
  uint uVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  char *pcVar23;
  long64 lVar24;
  long64 lVar25;
  ulong64 uVar26;
  node *pnVar27;
  float fVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  char acStack_c0 [32];
  rect local_a0;
  flags local_4;
  
  local_4 = (flags)0x35;
  local_a0.hi.x = 4;
  local_a0.hi.y = 3;
  local_a0.lo.x = 0;
  local_a0.lo.y = 0;
  iVar2 = rect_area((rect *)&DAT_140025050);
  rect_grow(&local_a0,param_1);
  iVar3 = rect_area(&local_a0);
  dVar30 = catalog_total();
  if (param_1 < 2) {
    pcVar23 = "nut";
  }
  else {
    pcVar23 = param_2[1];
  }
  iVar4 = catalog_find(pcVar23);
  iVar5 = count_chars("mississippi",'s');
  copy_upper(acStack_c0,"shapes");
  iVar6 = str_hash(acStack_c0);
  iVar7 = flags_bump(&local_4);
  iVar8 = sum_all(4);
  iVar9 = find_pair((int *)&DAT_140025060,5,0x19);
  iVar10 = goto_retry(param_1 * 0x14);
  iVar11 = dispatch(param_1 % 3,6,7);
  if (param_1 < -2) {
    pnVar27 = (node *)0x0;
  }
  else {
    iVar12 = 0;
    pnVar27 = (node *)0x0;
    do {
      pnVar27 = list_push(pnVar27,iVar12 * iVar12);
      iVar12 = iVar12 + 1;
    } while ((param_1 + 2U & ((int)(param_1 + 2U) >> 0x1f ^ 0xffffffffU)) + 1 != iVar12);
  }
  iVar12 = nested_switch(param_1,1);
  uVar13 = flags_pack(1,5,param_1);
  iVar14 = float_to_int_clamped((double)param_1 * 400.5);
  dVar31 = poly((double)param_1);
  fVar28 = scale_f(1.5,param_1);
  dVar32 = lerp(1.0,5.0,0.25);
  fVar29 = union_float_bits(0x3f800000);
  uVar15 = union_swap(0x11223344);
  iVar16 = point_dist2((point)((ulonglong)(uint)param_1 | 0x200000000),
                       (point)((ulonglong)(param_1 + 1) << 0x20 | 5));
  iVar17 = list_sum(pnVar27);
  list_free(pnVar27);
  iVar18 = fib(param_1 + 8);
  lVar1 = g_big;
  lVar24 = mul64(g_big,(longlong)param_1);
  lVar25 = div64(lVar1,(longlong)param_1);
  uVar26 = mod64(lVar1,1000);
  iVar19 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar20 = next_id();
  iVar21 = next_id();
  iVar22 = table_lookup(param_1);
  uVar13 = iVar3 + iVar2 + iVar4 + iVar5 + iVar6 + (int)dVar30 +
           iVar7 + iVar8 + iVar9 + iVar10 + iVar11 + iVar12 + uVar13 + (int)fVar29 + uVar15 + iVar14
           + iVar16 + iVar17 + iVar18 + iVar19 + iVar20 + (int)lVar25 + (int)lVar24 + (int)uVar26 +
           iVar21 + iVar22 + g_counter + (int)(dVar31 + dVar32 + (double)fVar28);
  log_value("total",uVar13);
  return uVar13 & 0xff;
}

