
int main(int argc,char **argv)

{
  long lVar1;
  int iVar2;
  int extraout_EAX;
  int iVar3;
  int extraout_EAX_00;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  node *head;
  longlong lVar10;
  ulonglong uVar11;
  int count;
  int iVar12;
  rect *r_00;
  char *name;
  int iVar13;
  longlong lVar14;
  long in_FS_OFFSET;
  float fVar15;
  float fVar16;
  double dVar17;
  double dVar18;
  double dVar19;
  double x;
  flags f;
  rect r;
  int pairs [5];
  char buf [32];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  pairs[4] = 0x19;
  r.lo.x = 0;
  r.lo.y = 0;
  r.hi.x = 4;
  r.hi.y = 3;
  f.count = 3;
  pairs[0] = 1;
  pairs[1] = 4;
  pairs[2] = 9;
  pairs[3] = 0x10;
  iVar2 = point_dist2((point)((ulong)(uint)argc | 0x200000000),
                      (point)((ulong)(argc + 1) << 0x20 | 5));
  r_00 = &r;
  iVar3 = argc;
  rect_area(r_00);
  rect_grow(r_00,iVar3);
  iVar2 = iVar2 + extraout_EAX;
  iVar3 = rect_area(r_00);
  iVar2 = iVar2 + iVar3;
  union_swap(0x11223344);
  fVar15 = union_float_bits(0x3f800000);
  name = "nut";
  dVar17 = catalog_total();
  if (1 < argc) {
    name = argv[1];
  }
  iVar4 = catalog_find(name);
  lVar14 = (longlong)argc;
  iVar5 = count_chars("mississippi",'s');
  copy_upper(buf,"shapes");
  iVar8 = 5;
  iVar6 = str_hash(buf);
  iVar3 = argc;
  dVar18 = lerp(1.0,5.0,0.25);
  fVar16 = scale_f(1.5,iVar3);
  iVar9 = 1;
  dVar18 = (double)fVar16 + dVar18;
  x = (double)argc;
  dVar19 = poly(x);
  iVar13 = (int)(dVar18 + dVar19);
  iVar3 = float_to_int_clamped(x * 400.5);
  iVar3 = iVar13 + (int)dVar17 + iVar4 + (int)fVar15 + extraout_EAX_00 + iVar2 + iVar5 + iVar6 +
          iVar3;
  uVar7 = flags_pack(iVar9,iVar8,count);
  iVar2 = flags_bump(&f);
  iVar4 = sum_all(4);
  iVar5 = find_pair(pairs,5,0x19);
  iVar6 = nested_switch(argc,1);
  iVar9 = 6;
  iVar8 = goto_retry(argc * 0x14);
  iVar9 = dispatch(argc % 3,iVar9,7);
                    /* Unresolved local var: int i@[???] */
  if (argc < -2) {
    head = (node *)0x0;
  }
  else {
    iVar13 = 0;
    head = (node *)0x0;
    do {
      iVar12 = iVar13 * iVar13;
      iVar13 = iVar13 + 1;
      head = list_push(head,iVar12);
    } while (iVar13 <= argc + 2);
  }
  iVar12 = list_sum(head);
  list_free(head);
  iVar13 = fib(argc + 8);
  iVar13 = iVar5 + iVar6 + iVar8 + uVar7 + iVar2 + iVar3 + iVar4 + iVar9 + iVar12 + iVar13;
  uVar11 = g_big;
  lVar10 = mul64(g_big,lVar14);
  lVar14 = div64(uVar11,lVar14);
  uVar11 = mod64(uVar11,1000);
  iVar3 = shifts(argc * -0x40,0x80000000,argc);
  iVar2 = next_id();
  iVar4 = next_id();
  iVar5 = table_lookup(argc);
  uVar7 = iVar2 + iVar4 + iVar5 + g_counter +
          (int)lVar10 + (int)lVar14 + (int)uVar11 + iVar13 + iVar3;
  log_value("total",uVar7);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7 & 0xff;
}

