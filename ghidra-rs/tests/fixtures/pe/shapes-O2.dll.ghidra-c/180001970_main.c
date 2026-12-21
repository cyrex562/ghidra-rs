
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int __cdecl main(int _Argc,char **_Argv,char **_Env)

{
  double dVar1;
  double dVar2;
  double dVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int *piVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  char *pcVar13;
  ulonglong uVar14;
  undefined8 uVar15;
  uint uVar16;
  int iVar17;
  float fVar18;
  float fVar19;
  byte local_118 [32];
  undefined8 local_f8;
  undefined8 uStack_f0;
  uint local_e4;
  int local_e0;
  int local_dc;
  int local_d8;
  uint local_d4;
  uint local_d0;
  int local_cc;
  uint local_c8;
  int local_c4;
  uint local_c0;
  int local_bc;
  uint local_b8;
  uint local_b4;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  
                    /* 0x1970  23  main */
  FUN_180002230();
  local_f8 = 0;
  uStack_f0 = 0x300000004;
  local_e4 = 0x35;
  local_e0 = rect_area((int *)&DAT_18002a130);
  rect_grow((undefined1 (*) [16])&local_f8,_Argc);
  iVar4 = rect_area((int *)&local_f8);
  dVar1 = catalog_total();
  if (_Argc < 2) {
    pcVar13 = "nut";
  }
  else {
    pcVar13 = _Argv[1];
  }
  local_dc = catalog_find(pcVar13);
  local_d8 = count_chars("mississippi",'s');
  copy_upper((longlong)local_118,0x18002a164);
  local_d4 = str_hash(local_118);
  local_d0 = flags_bump(&local_e4);
  uVar15 = 3;
  iVar5 = sum_all(4);
  local_cc = find_pair(0x18002a140,5,0x19);
  local_c8 = goto_retry(_Argc * 0x14);
  local_c4 = dispatch(_Argc % 3,6,7);
  iVar17 = 0;
  if (_Argc < -2) {
    piVar9 = (int *)0x0;
  }
  else {
    iVar6 = _Argc + 2;
    if (iVar6 < 1) {
      iVar6 = 0;
    }
    piVar9 = (int *)0x0;
    do {
      piVar9 = (int *)list_push(piVar9,iVar17 * iVar17);
      iVar17 = iVar17 + 1;
    } while (iVar6 + 1 != iVar17);
  }
  local_c0 = nested_switch(_Argc,1);
  local_b8 = flags_pack(1,5,_Argc);
  local_bc = float_to_int_clamped((double)_Argc * 400.5);
  dVar2 = poly((double)_Argc);
  fVar18 = scale_f(1.5,_Argc);
  dVar3 = lerp(1.0,5.0,0.25);
  fVar19 = union_float_bits(1.0);
  local_b4 = union_swap(0x11223344);
  local_ac = point_dist2((ulonglong)(uint)_Argc | 0x200000000,(ulonglong)(_Argc + 1) << 0x20 | 5);
  local_a8 = (int)fVar19;
  local_9c = (int)dVar1;
  local_b0 = (int)((double)fVar18 + dVar3 + dVar2);
  local_a4 = list_sum(piVar9);
  list_free(piVar9);
  local_a0 = fib(_Argc + 8);
  uVar12 = g_big;
  lVar10 = mul64(g_big,(longlong)_Argc);
  uVar11 = div64(uVar12,(longlong)_Argc);
  uVar12 = mod64(uVar12,1000);
  uVar14 = (ulonglong)(uint)_Argc;
  iVar17 = shifts(_Argc * -0x40,0x80000000,(byte)_Argc);
  iVar6 = next_id();
  iVar7 = next_id();
  iVar8 = table_lookup(_Argc);
  uVar16 = iVar5 + local_cc + local_c8 + local_c4 + local_c0 + local_b8 +
           iVar4 + local_e0 + local_dc + local_d8 + local_d4 + local_d0 + local_9c + local_a8 +
           local_b4 + local_ac + local_bc + local_a4 + local_a0 + iVar17 + iVar6 +
           (int)uVar12 + (int)uVar11 + (int)lVar10 + iVar7 + local_b0 + iVar8 + _g_counter;
  log_value("total",uVar16,uVar14,uVar15);
  return uVar16 & 0xff;
}

