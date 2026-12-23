
/* WARNING: Unknown calling convention */

int main(int argc,char **argv)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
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
  int in_GS_OFFSET;
  longlong lVar23;
  longlong lVar24;
  unsigned_long_long uVar25;
  float fVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  point a;
  point b;
  char *local_b8;
  int i;
  node *head;
  int total;
  point q;
  point p;
  flags f;
  rect r;
  int pairs [5];
  char buf [32];
  
  iVar1 = *(int *)(in_GS_OFFSET + 0x14);
  r.lo.x = 0;
  r.lo.y = 0;
  r.hi.x = 4;
  r.hi.y = 3;
  f = (flags)0x35;
  memcpy(pairs,&DAT_000104c0,0x14);
  a.y = 2;
  a.x = argc;
  b.y = argc + 1;
  b.x = 5;
  iVar2 = point_dist2(a,b);
  iVar3 = rect_area(&r);
  rect_grow(&r,argc);
  iVar4 = rect_area(&r);
  uVar5 = union_swap(0x11223344);
  fVar26 = union_float_bits(0x3f800000);
  dVar28 = catalog_total();
  if (argc < 2) {
    local_b8 = "nut";
  }
  else {
    local_b8 = argv[1];
  }
  iVar6 = catalog_find(local_b8);
  iVar7 = count_chars("mississippi",'s');
  copy_upper(buf,"shapes");
  iVar8 = str_hash(buf);
  dVar29 = lerp(1.0,5.0,0.25);
  fVar27 = scale_f(1.5,argc);
  dVar30 = poly((double)argc);
  iVar9 = float_to_int_clamped((double)argc * 400.5);
  uVar10 = flags_pack(1,5,argc);
  iVar11 = flags_bump(&f);
  iVar12 = sum_all(4);
  iVar13 = find_pair(pairs,5,0x19);
  iVar14 = nested_switch(argc,1);
  iVar15 = goto_retry(argc * 0x14);
  iVar16 = dispatch(argc % 3,6,7);
  head = (node *)0x0;
  for (i = 0; i < argc + 3; i = i + 1) {
    head = list_push(head,i * i);
  }
  iVar17 = list_sum(head);
  list_free(head);
  iVar18 = fib(argc + 8);
  lVar23 = mul64(g_big,(longlong)argc);
  lVar24 = div64(g_big,(longlong)argc);
  uVar25 = mod64(g_big,1000);
  iVar19 = shifts(argc * -0x40,0x80000000,argc);
  iVar20 = next_id();
  iVar21 = next_id();
  iVar22 = table_lookup(argc);
  uVar5 = iVar16 + iVar13 + iVar14 + iVar15 +
                   iVar12 + uVar10 + iVar11 +
                            iVar9 + (int)(dVar29 + (double)fVar27 + dVar30) +
                                    iVar8 + iVar7 + (int)dVar28 + iVar6 +
                                                    uVar5 + (int)fVar26 + iVar4 + iVar2 + iVar3 +
          iVar17 + iVar18 + (int)lVar23 + (int)lVar24 + (int)uVar25 + iVar19 +
          iVar20 + iVar21 + iVar22 + g_counter;
  log_value("total",uVar5);
  if (*(int *)(in_GS_OFFSET + 0x14) != iVar1) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5 & 0xff;
}

