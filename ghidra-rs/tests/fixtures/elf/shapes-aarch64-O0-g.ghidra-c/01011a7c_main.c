
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int main(int argc,char **argv)

{
  point b;
  point a;
  int iVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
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
  longlong lVar22;
  longlong lVar23;
  unsigned_long_long uVar24;
  float fVar25;
  float fVar26;
  double dVar27;
  double dVar28;
  double dVar29;
  char *local_d0;
  int local_ac;
  node *local_a8;
  flags local_74;
  rect local_70;
  int local_60 [6];
  char acStack_48 [32];
  long local_28;
  
                    /* Unresolved local var: point p@[???]
                       Unresolved local var: point q@[???]
                       Unresolved local var: rect r@[???]
                       Unresolved local var: flags f@[???]
                       Unresolved local var: char[32] buf@[???]
                       Unresolved local var: int[5] pairs@[???]
                       Unresolved local var: int total@[???]
                       Unresolved local var: node * head@[DW_OP_breg31(sp): +136] */
  local_28 = ___stack_chk_guard;
  local_70.hi.x = 4;
  local_70.hi.y = 3;
  local_70.lo.x = 0;
  local_70.lo.y = 0;
  local_74 = (flags)0x35;
  local_60[2] = 9;
  local_60[3] = 0x10;
  local_60[0] = 1;
  local_60[1] = 4;
  local_60[4] = 0x19;
  a.y = 2;
  a.x = argc;
  b.y = argc + 1;
  b.x = 5;
  iVar1 = point_dist2(a,b);
  iVar2 = rect_area(&local_70);
  rect_grow(&local_70,argc);
  iVar3 = rect_area(&local_70);
  uVar4 = union_swap(0x11223344);
  fVar25 = union_float_bits(0x3f800000);
  dVar27 = catalog_total();
  if (argc < 2) {
    local_d0 = "nut";
  }
  else {
    local_d0 = argv[1];
  }
  iVar5 = catalog_find(local_d0);
  iVar6 = count_chars("mississippi",'s');
  copy_upper(acStack_48,"shapes");
  iVar7 = str_hash(acStack_48);
  dVar28 = lerp(1.0,5.0,0.25);
  fVar26 = scale_f(1.5,argc);
  dVar29 = poly((double)argc);
  iVar8 = float_to_int_clamped((double)argc * 400.5);
  uVar9 = flags_pack(1,5,argc);
  iVar10 = flags_bump(&local_74);
  iVar11 = sum_all(4,1,2,3,(ulong)(uint)argc);
  iVar12 = find_pair(local_60,5,0x19);
  iVar13 = nested_switch(argc,1);
  iVar14 = goto_retry(argc * 0x14);
  iVar15 = dispatch(argc % 3,6,7);
  local_a8 = (node *)0x0;
                    /* Unresolved local var: int i@[DW_OP_breg31(sp): +132] */
  for (local_ac = 0; local_ac < argc + 3; local_ac = local_ac + 1) {
    local_a8 = list_push(local_a8,local_ac * local_ac);
  }
  iVar16 = list_sum(local_a8);
  list_free(local_a8);
  iVar17 = fib(argc + 8);
  lVar22 = mul64(g_big,(long)argc);
  lVar23 = div64(g_big,(long)argc);
  uVar24 = mod64(g_big,1000);
  iVar18 = shifts(argc * -0x40,0x80000000,argc);
  iVar19 = next_id();
  iVar20 = next_id();
  iVar21 = table_lookup(argc);
  uVar4 = iVar1 + iVar2 + iVar3 + uVar4 + (int)fVar25 + (int)dVar27 + iVar5 + iVar6 + iVar7 +
          (int)(dVar28 + (double)fVar26 + dVar29) + iVar8 + uVar9 + iVar10 + iVar11 +
          iVar12 + iVar13 + iVar14 + iVar15 + iVar16 + iVar17 +
          (int)lVar22 + (int)lVar23 + (int)uVar24 + iVar18 + iVar19 + iVar20 + iVar21 + g_counter;
  log_value("total",uVar4);
  if (___stack_chk_guard - local_28 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_28);
  }
  return uVar4 & 0xff;
}

