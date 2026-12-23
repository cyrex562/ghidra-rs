
int main(int _Argc,char **_Argv,char **_Env)

{
  uint uVar1;
  uint uVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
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
  int *piVar25;
  int iVar26;
  uint in_fpscr;
  undefined4 uVar27;
  undefined4 uVar28;
  float fVar29;
  undefined4 uVar30;
  float fVar31;
  undefined4 extraout_s1;
  undefined4 extraout_s1_00;
  undefined4 extraout_s1_01;
  double dVar32;
  undefined8 uVar33;
  undefined8 uVar34;
  byte abStack_84 [32];
  uint local_64;
  int local_60 [15];
  
                    /* 0x1611  23  main */
  local_60[0] = 0;
  local_60[1] = 0;
  local_60[2] = 4;
  local_60[3] = 3;
  local_64 = 0x35;
  iVar4 = rect_area((int *)&DAT_1002c048);
  rect_grow(local_60,_Argc);
  iVar5 = rect_area(local_60);
  uVar27 = catalog_total();
  if (_Argc < 2) {
    pcVar6 = "nut";
  }
  else {
    pcVar6 = _Argv[1];
  }
  iVar7 = catalog_find(pcVar6);
  iVar8 = count_chars("mississippi",'s');
  copy_upper((undefined8 *)abStack_84,(undefined1 (*) [16])"shapes");
  uVar9 = str_hash(abStack_84);
  uVar10 = flags_bump(&local_64);
  iVar11 = sum_all(4);
  iVar12 = find_pair((int *)&DAT_1002c058,5,0x19);
  uVar13 = goto_retry(_Argc * 0x14);
  iVar14 = dispatch(_Argc % 3,6,7);
  piVar25 = (int *)0x0;
  if (-3 < _Argc) {
    iVar26 = 0;
    do {
      piVar25 = (int *)list_push(piVar25,iVar26 * iVar26);
      iVar26 = iVar26 + 1;
    } while ((_Argc + 2U & ~((int)(_Argc + 2U) >> 0x1f)) + 1 != iVar26);
  }
  uVar15 = nested_switch(_Argc,1);
  sVar3 = flags_pack(1,5,(short)_Argc);
  dVar32 = (double)VectorSignedToFloat(_Argc,(byte)(in_fpscr >> 0x16) & 3);
  iVar26 = float_to_int_clamped(SUB84(dVar32 * 400.5,0),(int)((ulonglong)(dVar32 * 400.5) >> 0x20));
  uVar28 = poly();
  fVar29 = scale_f(1.5,_Argc);
  uVar30 = lerp();
  fVar31 = union_float_bits(1.0);
  uVar16 = union_swap(0x11223344);
  iVar17 = point_dist2(_Argc,2,5,_Argc + 1);
  iVar18 = list_sum(piVar25);
  list_free(piVar25);
  iVar19 = fib(_Argc + 8);
  uVar2 = DAT_1003600c;
  uVar1 = g_big;
  uVar33 = mul64(g_big,DAT_1003600c,_Argc,_Argc >> 0x1f);
  iVar20 = div64(uVar1,uVar2,_Argc,_Argc >> 0x1f);
  uVar34 = mod64(uVar1,uVar2,1000,0);
  iVar21 = shifts(_Argc * -0x40,0x80000000,_Argc);
  iVar22 = next_id();
  iVar23 = next_id();
  iVar24 = table_lookup(_Argc);
  uVar9 = iVar24 + iVar18 + iVar4 + iVar5 + (int)(longlong)(double)CONCAT44(extraout_s1,uVar27) +
                            iVar7 + iVar8 + uVar9 + uVar10 + iVar11 + iVar12 + uVar13 + iVar14 +
                            uVar15 + (int)sVar3 + iVar26 + (int)fVar31 + uVar16 + iVar17 +
                            (int)(longlong)
                                 ((double)CONCAT44(extraout_s1_00,uVar28) +
                                 (double)CONCAT44(extraout_s1_01,uVar30) + (double)fVar29) + iVar19
                   + iVar21 + iVar22 + iVar20 + (int)uVar33 + (int)uVar34 + iVar23 + g_counter;
  log_value("total");
  return uVar9 & 0xff;
}

