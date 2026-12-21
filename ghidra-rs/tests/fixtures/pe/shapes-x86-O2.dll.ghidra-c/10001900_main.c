
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int __cdecl main(int _Argc,char **_Argv,char **_Env)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  char *pcVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int *piVar24;
  float10 fVar25;
  float10 fVar26;
  float10 fVar27;
  double dVar28;
  undefined8 uVar29;
  undefined8 uVar30;
  undefined8 uVar31;
  uint local_78;
  float10 local_74;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  double local_58;
  double local_50;
  double local_48;
  double local_40;
  byte local_34 [36];
  
                    /* 0x1900  23  main */
  FUN_10002170();
  local_5c = 3;
  local_60 = 4;
  local_64 = 0;
  local_68 = 0;
  local_78 = 0x35;
  iVar3 = rect_area((int *)&DAT_100360fc);
  rect_grow((undefined1 (*) [16])&local_68,_Argc);
  iVar4 = rect_area((int *)&local_68);
  fVar25 = catalog_total();
  local_40 = (double)fVar25;
  pcVar5 = "nut";
  if (1 < _Argc) {
    pcVar5 = _Argv[1];
  }
  iVar6 = catalog_find(pcVar5);
  iVar7 = count_chars("mississippi",'s');
  copy_upper((int)local_34,0x10036130);
  uVar8 = str_hash(local_34);
  uVar9 = flags_bump(&local_78);
  iVar10 = sum_all(4,1);
  iVar11 = find_pair(0x1003610c,5,0x19);
  uVar12 = goto_retry(_Argc * 0x14);
  iVar13 = dispatch(_Argc % 3,6,7);
  piVar24 = (int *)0x0;
  if (-3 < _Argc) {
    iVar23 = _Argc + 2;
    iVar22 = 0;
    if (iVar23 < 1) {
      iVar23 = 0;
    }
    piVar24 = (int *)0x0;
    do {
      piVar24 = (int *)list_push(piVar24,iVar22 * iVar22);
      iVar22 = iVar22 + 1;
    } while (iVar23 + 1 != iVar22);
  }
  uVar14 = nested_switch(_Argc,1);
  uVar15 = flags_pack(1,5,_Argc);
  iVar23 = float_to_int_clamped((double)_Argc * 400.5);
  fVar26 = poly((double)_Argc);
  local_48 = (double)fVar26;
  local_74 = scale_f(1.5,_Argc);
  fVar26 = lerp(1.0,5.0,0.25);
  local_58 = (double)fVar26;
  fVar27 = union_float_bits(1.0);
  uVar16 = union_swap(0x11223344);
  iVar22 = point_dist2(_Argc,2,5,_Argc + 1);
  local_50 = (double)local_74;
  dVar28 = (double)fVar26 + local_50 + local_48;
  iVar17 = list_sum(piVar24);
  local_74 = (float10)CONCAT64(local_74._4_6_,iVar17);
  list_free(piVar24);
  iVar17 = fib(_Argc + 8);
  uVar2 = DAT_1004000c;
  uVar1 = g_big;
  uVar29 = mul64(g_big,DAT_1004000c,_Argc,_Argc >> 0x1f);
  uVar30 = div64(uVar1,uVar2,_Argc,_Argc >> 0x1f);
  uVar31 = mod64(uVar1,uVar2,1000,0);
  iVar18 = shifts(_Argc * -0x40,0x80000000,(byte)_Argc);
  iVar19 = next_id();
  iVar20 = next_id();
  iVar21 = table_lookup(_Argc);
  uVar8 = iVar10 + iVar11 + uVar12 + iVar13 + uVar14 + uVar15 + iVar23 +
          iVar4 + iVar3 + iVar6 + iVar7 + uVar8 + uVar9 + (int)fVar25 + uVar16 + iVar22 +
          (int)fVar27 + local_74._0_4_ + iVar17 + iVar18 + iVar19 +
          (int)uVar31 + (int)uVar30 + (int)uVar29 + iVar20 + iVar21 + (int)dVar28 + _g_counter;
  log_value(0x37);
  return uVar8 & 0xff;
}

