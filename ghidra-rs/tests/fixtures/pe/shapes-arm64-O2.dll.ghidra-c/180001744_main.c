
int main(int _Argc,char **_Argv,char **_Env)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  char *pcVar22;
  longlong lVar23;
  longlong lVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  undefined8 uVar27;
  ulonglong uVar28;
  undefined8 in_x5;
  undefined8 in_x6;
  undefined8 in_x7;
  int *piVar29;
  float fVar30;
  float fVar31;
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  byte abStack_c0 [32];
  int local_a0 [4];
  uint local_4;
  
                    /* 0x1744  23  main */
  local_4 = 0x35;
  local_a0[2] = 4;
  local_a0[3] = 3;
  local_a0[0] = 0;
  local_a0[1] = 0;
  iVar1 = rect_area((int *)&DAT_180025050);
  rect_grow((undefined8 *)local_a0,_Argc);
  iVar2 = rect_area(local_a0);
  auVar32 = catalog_total();
  if (_Argc < 2) {
    pcVar22 = "nut";
  }
  else {
    pcVar22 = _Argv[1];
  }
  iVar3 = catalog_find(pcVar22);
  iVar4 = count_chars("mississippi",'s');
  copy_upper((longlong)abStack_c0,0x180025084);
  uVar5 = str_hash(abStack_c0);
  uVar6 = flags_bump(&local_4);
  uVar27 = 3;
  uVar28 = (ulonglong)(uint)_Argc;
  iVar7 = sum_all(4);
  iVar8 = find_pair((int *)&DAT_180025060,5,0x19);
  uVar9 = goto_retry(_Argc * 0x14);
  iVar10 = dispatch(_Argc % 3,6,7);
  if (_Argc < -2) {
    piVar29 = (int *)0x0;
  }
  else {
    iVar13 = 0;
    piVar29 = (int *)0x0;
    do {
      piVar29 = (int *)list_push(piVar29,iVar13 * iVar13);
      iVar13 = iVar13 + 1;
    } while ((_Argc + 2U & ((int)(_Argc + 2U) >> 0x1f ^ 0xffffffffU)) + 1 != iVar13);
  }
  uVar11 = nested_switch(_Argc,1);
  uVar12 = flags_pack(1,5,_Argc);
  iVar13 = float_to_int_clamped((double)_Argc * 400.5);
  auVar33 = poly((double)_Argc);
  fVar30 = scale_f(1.5,_Argc);
  auVar34 = lerp(1.0,5.0,0.25);
  fVar31 = union_float_bits(1.0);
  uVar14 = union_swap(0x11223344);
  iVar15 = point_dist2((ulonglong)(uint)_Argc | 0x200000000,(ulonglong)(_Argc + 1) << 0x20 | 5);
  iVar16 = list_sum(piVar29);
  list_free(piVar29);
  iVar17 = fib(_Argc + 8);
  uVar25 = g_big;
  lVar23 = mul64(g_big,(longlong)_Argc);
  lVar24 = div64(uVar25,(longlong)_Argc);
  uVar25 = mod64(uVar25,1000);
  uVar26 = (ulonglong)(uint)_Argc;
  iVar18 = shifts(_Argc * -0x40,0x80000000,_Argc);
  iVar19 = next_id();
  iVar20 = next_id();
  iVar21 = table_lookup(_Argc);
  uVar5 = iVar2 + iVar1 + iVar3 + iVar4 + uVar5 + (int)auVar32._0_8_ +
          uVar6 + iVar7 + iVar8 + uVar9 + iVar10 + uVar11 + uVar12 + (int)fVar31 + uVar14 + iVar13 +
          iVar15 + iVar16 + iVar17 + iVar18 + iVar19 + (int)lVar24 + (int)lVar23 + (int)uVar25 +
          iVar20 + iVar21 + g_counter + (int)(auVar33._0_8_ + auVar34._0_8_ + (double)fVar30);
  log_value("total",(ulonglong)uVar5,uVar26,uVar27,uVar28,in_x5,in_x6,in_x7);
  return uVar5 & 0xff;
}

