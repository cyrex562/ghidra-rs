
int __cdecl main(int param_1,char **param_2)

{
  double dVar1;
  double dVar2;
  double dVar3;
  long64 lVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  node *pnVar10;
  long64 lVar11;
  long64 lVar12;
  ulong64 uVar13;
  char *pcVar14;
  uint uVar15;
  int iVar16;
  float fVar17;
  float fVar18;
  char local_118 [32];
  rect local_f8;
  flags local_e4;
  int local_e0;
  int local_dc;
  int local_d8;
  int local_d4;
  int local_d0;
  int local_cc;
  int local_c8;
  int local_c4;
  int local_c0;
  int local_bc;
  uint local_b8;
  uint local_b4;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  
  __main();
  local_f8.lo.x = 0;
  local_f8.lo.y = 0;
  local_f8.hi.x = 4;
  local_f8.hi.y = 3;
  local_e4 = (flags)0x35;
  local_e0 = rect_area((rect *)&DAT_14002a130);
  rect_grow(&local_f8,param_1);
  iVar5 = rect_area(&local_f8);
  dVar1 = catalog_total();
  if (param_1 < 2) {
    pcVar14 = "nut";
  }
  else {
    pcVar14 = param_2[1];
  }
  local_dc = catalog_find(pcVar14);
  local_d8 = count_chars("mississippi",'s');
  copy_upper(local_118,"shapes");
  local_d4 = str_hash(local_118);
  local_d0 = flags_bump(&local_e4);
  iVar6 = sum_all(4);
  local_cc = find_pair((int *)&DAT_14002a140,5,0x19);
  local_c8 = goto_retry(param_1 * 0x14);
  local_c4 = dispatch(param_1 % 3,6,7);
  iVar16 = 0;
  if (param_1 < -2) {
    pnVar10 = (node *)0x0;
  }
  else {
    iVar7 = param_1 + 2;
    if (iVar7 < 1) {
      iVar7 = 0;
    }
    pnVar10 = (node *)0x0;
    do {
      pnVar10 = list_push(pnVar10,iVar16 * iVar16);
      iVar16 = iVar16 + 1;
    } while (iVar7 + 1 != iVar16);
  }
  local_c0 = nested_switch(param_1,1);
  local_b8 = flags_pack(1,5,param_1);
  local_bc = float_to_int_clamped((double)param_1 * 400.5);
  dVar2 = poly((double)param_1);
  fVar17 = scale_f(1.5,param_1);
  dVar3 = lerp(1.0,5.0,0.25);
  fVar18 = union_float_bits(0x3f800000);
  local_b4 = union_swap(0x11223344);
  local_ac = point_dist2((point)((ulonglong)(uint)param_1 | 0x200000000),
                         (point)((ulonglong)(param_1 + 1) << 0x20 | 5));
  local_a8 = (int)fVar18;
  local_9c = (int)dVar1;
  local_b0 = (int)((double)fVar17 + dVar3 + dVar2);
  local_a4 = list_sum(pnVar10);
  list_free(pnVar10);
  local_a0 = fib(param_1 + 8);
  lVar4 = g_big;
  lVar11 = mul64(g_big,(longlong)param_1);
  lVar12 = div64(lVar4,(longlong)param_1);
  uVar13 = mod64(lVar4,1000);
  iVar16 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar7 = next_id();
  iVar8 = next_id();
  iVar9 = table_lookup(param_1);
  uVar15 = iVar6 + local_cc + local_c8 + local_c4 + local_c0 + local_b8 +
           iVar5 + local_e0 + local_dc + local_d8 + local_d4 + local_d0 + local_9c + local_a8 +
           local_b4 + local_ac + local_bc + local_a4 + local_a0 + iVar16 + iVar7 +
           (int)uVar13 + (int)lVar12 + (int)lVar11 + iVar8 + local_b0 + iVar9 + g_counter;
  log_value("total",uVar15);
  return uVar15 & 0xff;
}

