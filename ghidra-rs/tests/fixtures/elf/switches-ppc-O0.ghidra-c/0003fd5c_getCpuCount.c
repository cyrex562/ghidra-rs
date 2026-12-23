
/* WARNING: Removing unreachable block (ram,0x00040c0c) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

u32 getCpuCount(void)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int *piVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  uint uVar39;
  uint uVar41;
  ulonglong uVar40;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  char in_RESERVE;
  cpu_set_t local_c8;
  
                    /* Unresolved local var: u32 cpu_count@[???]
                       Unresolved local var: u32 n@[???] */
  uVar1 = (ulonglong)(uint)heap_SmpAllocator_global._24576_4_;
  if ((ulonglong)(uint)heap_SmpAllocator_global._24576_4_ == 0) {
                    /* Unresolved local var: usize[32] cpu_set@[???]
                       Unresolved local var: usize[32] set@[???] */
    iVar2 = sched_getaffinity(0,0x80,&local_c8);
                    /* Unresolved local var: usize x@[???] */
    if (((iVar2 == -1) && (piVar19 = __errno_location(), *piVar19 != 0)) ||
       (uVar3 = local_c8.__bits[0x1f] - (local_c8.__bits[0x1f] >> 1 & 0x55555555),
       uVar21 = (ulonglong)local_c8.__bits[0] - (ulonglong)(local_c8.__bits[0] >> 1 & 0x55555555),
       uVar22 = (ulonglong)local_c8.__bits[1] - (ulonglong)(local_c8.__bits[1] >> 1 & 0x55555555),
       uVar23 = (ulonglong)local_c8.__bits[2] - (ulonglong)(local_c8.__bits[2] >> 1 & 0x55555555),
       uVar25 = (ulonglong)local_c8.__bits[3] - (ulonglong)(local_c8.__bits[3] >> 1 & 0x55555555),
       uVar26 = (ulonglong)local_c8.__bits[4] - (ulonglong)(local_c8.__bits[4] >> 1 & 0x55555555),
       uVar1 = (ulonglong)local_c8.__bits[5] - (ulonglong)(local_c8.__bits[5] >> 1 & 0x55555555),
       uVar50 = (ulonglong)local_c8.__bits[6] - (ulonglong)(local_c8.__bits[6] >> 1 & 0x55555555),
       uVar48 = (ulonglong)local_c8.__bits[7] - (ulonglong)(local_c8.__bits[7] >> 1 & 0x55555555),
       uVar24 = (ulonglong)local_c8.__bits[8] - (ulonglong)(local_c8.__bits[8] >> 1 & 0x55555555),
       uVar29 = (ulonglong)local_c8.__bits[9] - (ulonglong)(local_c8.__bits[9] >> 1 & 0x55555555),
       uVar47 = (ulonglong)local_c8.__bits[10] - (ulonglong)(local_c8.__bits[10] >> 1 & 0x55555555),
       uVar46 = (ulonglong)local_c8.__bits[0xb] -
                (ulonglong)(local_c8.__bits[0xb] >> 1 & 0x55555555),
       uVar49 = (ulonglong)local_c8.__bits[0xc] -
                (ulonglong)(local_c8.__bits[0xc] >> 1 & 0x55555555),
       uVar30 = (ulonglong)local_c8.__bits[0xd] -
                (ulonglong)(local_c8.__bits[0xd] >> 1 & 0x55555555),
       uVar28 = (ulonglong)local_c8.__bits[0xe] -
                (ulonglong)(local_c8.__bits[0xe] >> 1 & 0x55555555),
       uVar27 = (ulonglong)local_c8.__bits[0xf] -
                (ulonglong)(local_c8.__bits[0xf] >> 1 & 0x55555555),
       uVar45 = (ulonglong)local_c8.__bits[0x10] -
                (ulonglong)(local_c8.__bits[0x10] >> 1 & 0x55555555),
       uVar44 = (ulonglong)local_c8.__bits[0x11] -
                (ulonglong)(local_c8.__bits[0x11] >> 1 & 0x55555555),
       uVar43 = (ulonglong)local_c8.__bits[0x12] -
                (ulonglong)(local_c8.__bits[0x12] >> 1 & 0x55555555),
       uVar42 = (ulonglong)local_c8.__bits[0x13] -
                (ulonglong)(local_c8.__bits[0x13] >> 1 & 0x55555555),
       uVar41 = local_c8.__bits[0x14] - (local_c8.__bits[0x14] >> 1 & 0x55555555),
       uVar40 = (ulonglong)local_c8.__bits[0x15] -
                (ulonglong)(local_c8.__bits[0x15] >> 1 & 0x55555555),
       uVar32 = local_c8.__bits[0x16] - (local_c8.__bits[0x16] >> 1 & 0x55555555),
       uVar33 = local_c8.__bits[0x17] - (local_c8.__bits[0x17] >> 1 & 0x55555555),
       uVar34 = local_c8.__bits[0x18] - (local_c8.__bits[0x18] >> 1 & 0x55555555),
       uVar35 = local_c8.__bits[0x19] - (local_c8.__bits[0x19] >> 1 & 0x55555555),
       uVar36 = local_c8.__bits[0x1a] - (local_c8.__bits[0x1a] >> 1 & 0x55555555),
       uVar37 = local_c8.__bits[0x1b] - (local_c8.__bits[0x1b] >> 1 & 0x55555555),
       uVar31 = (ulonglong)local_c8.__bits[0x1c] -
                (ulonglong)(local_c8.__bits[0x1c] >> 1 & 0x55555555),
       uVar38 = local_c8.__bits[0x1d] - (local_c8.__bits[0x1d] >> 1 & 0x55555555),
       uVar39 = local_c8.__bits[0x1e] - (local_c8.__bits[0x1e] >> 1 & 0x55555555),
       uVar20 = (uVar21 & 0x33333333) + (ulonglong)((uint)((uVar21 & 0xffffffff) >> 2) & 0x33333333)
       , uVar4 = ((uint)uVar22 & 0x33333333) + ((uint)((uVar22 & 0xffffffff) >> 2) & 0x33333333),
       uVar5 = ((uint)uVar23 & 0x33333333) + ((uint)((uVar23 & 0xffffffff) >> 2) & 0x33333333),
       uVar6 = ((uint)uVar25 & 0x33333333) + ((uint)((uVar25 & 0xffffffff) >> 2) & 0x33333333),
       uVar7 = ((uint)uVar26 & 0x33333333) + ((uint)((uVar26 & 0xffffffff) >> 2) & 0x33333333),
       uVar1 = (uVar1 & 0x33333333) + (ulonglong)((uint)((uVar1 & 0xffffffff) >> 2) & 0x33333333),
       uVar8 = ((uint)uVar50 & 0x33333333) + ((uint)((uVar50 & 0xffffffff) >> 2) & 0x33333333),
       uVar9 = ((uint)uVar48 & 0x33333333) + ((uint)((uVar48 & 0xffffffff) >> 2) & 0x33333333),
       uVar10 = ((uint)uVar24 & 0x33333333) + ((uint)((uVar24 & 0xffffffff) >> 2) & 0x33333333),
       uVar21 = (uVar29 & 0x33333333) + (ulonglong)((uint)((uVar29 & 0xffffffff) >> 2) & 0x33333333)
       , uVar11 = ((uint)uVar47 & 0x33333333) + ((uint)((uVar47 & 0xffffffff) >> 2) & 0x33333333),
       uVar12 = ((uint)uVar46 & 0x33333333) + ((uint)((uVar46 & 0xffffffff) >> 2) & 0x33333333),
       uVar13 = ((uint)uVar49 & 0x33333333) + ((uint)((uVar49 & 0xffffffff) >> 2) & 0x33333333),
       uVar14 = ((uint)uVar30 & 0x33333333) + ((uint)((uVar30 & 0xffffffff) >> 2) & 0x33333333),
       uVar15 = ((uint)uVar28 & 0x33333333) + ((uint)((uVar28 & 0xffffffff) >> 2) & 0x33333333),
       uVar22 = (uVar27 & 0x33333333) + (ulonglong)((uint)((uVar27 & 0xffffffff) >> 2) & 0x33333333)
       , uVar23 = (uVar45 & 0x33333333) +
                  (ulonglong)((uint)((uVar45 & 0xffffffff) >> 2) & 0x33333333),
       uVar16 = ((uint)uVar44 & 0x33333333) + ((uint)((uVar44 & 0xffffffff) >> 2) & 0x33333333),
       uVar17 = ((uint)uVar43 & 0x33333333) + ((uint)((uVar43 & 0xffffffff) >> 2) & 0x33333333),
       uVar24 = (uVar42 & 0x33333333) + (ulonglong)((uint)((uVar42 & 0xffffffff) >> 2) & 0x33333333)
       , uVar41 = (uVar41 & 0x33333333) + (uVar41 >> 2 & 0x33333333),
       uVar25 = (uVar40 & 0x33333333) + (ulonglong)((uint)((uVar40 & 0xffffffff) >> 2) & 0x33333333)
       , uVar32 = (uVar32 & 0x33333333) + (uVar32 >> 2 & 0x33333333),
       uVar33 = (uVar33 & 0x33333333) + (uVar33 >> 2 & 0x33333333),
       uVar34 = (uVar34 & 0x33333333) + (uVar34 >> 2 & 0x33333333),
       uVar35 = (uVar35 & 0x33333333) + (uVar35 >> 2 & 0x33333333),
       uVar36 = (uVar36 & 0x33333333) + (uVar36 >> 2 & 0x33333333),
       uVar37 = (uVar37 & 0x33333333) + (uVar37 >> 2 & 0x33333333),
       uVar18 = ((uint)uVar31 & 0x33333333) + ((uint)((uVar31 & 0xffffffff) >> 2) & 0x33333333),
       uVar38 = (uVar38 & 0x33333333) + (uVar38 >> 2 & 0x33333333),
       uVar39 = (uVar39 & 0x33333333) + (uVar39 >> 2 & 0x33333333),
       uVar3 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333),
       uVar1 = (ulonglong)((uVar4 + (uVar4 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)(((int)uVar20 + (int)(uVar20 >> 4) & 0xf0f0f0fU) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar5 + (uVar5 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar6 + (uVar6 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar7 + (uVar7 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)(((int)uVar1 + (int)(uVar1 >> 4) & 0xf0f0f0fU) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar8 + (uVar8 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar9 + (uVar9 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)((uVar10 + (uVar10 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
               (ulonglong)(((int)uVar21 + (int)(uVar21 >> 4) & 0xf0f0f0fU) * 0x1010101 >> 0x18) +
               (((longlong)(int)(uVar11 + (uVar11 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar12 + (uVar12 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar13 + (uVar13 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar14 + (uVar14 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar15 + (uVar15 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)((int)uVar22 + (int)(uVar22 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)((int)uVar23 + (int)(uVar23 >> 4) & 0xf0f0f0f) * 0x1010101 &
                0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar16 + (uVar16 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar17 + (uVar17 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)((int)uVar24 + (int)(uVar24 >> 4) & 0xf0f0f0f) * 0x1010101 &
                0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar41 + (uVar41 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)((int)uVar25 + (int)(uVar25 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar32 + (uVar32 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar33 + (uVar33 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar34 + (uVar34 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar35 + (uVar35 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar36 + (uVar36 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar37 + (uVar37 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar18 + (uVar18 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar38 + (uVar38 >> 4) & 0xf0f0f0f) * 0x1010101 &
                        0xffffffffU) >> 0x18) +
               (((longlong)(int)(uVar39 + (uVar39 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU) >>
               0x18) + (((longlong)(int)(uVar3 + (uVar3 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffffU
                        ) >> 0x18) & 0x3ff, 0x7f < uVar1)) {
      uVar1 = 0x80;
    }
    if ((ulonglong)(uint)heap_SmpAllocator_global._24576_4_ == 0) {
      if (in_RESERVE != '\0') {
        heap_SmpAllocator_global._24576_4_ = storeWordConditionalIndexed(uVar1,0,0xaa040);
      }
    }
    else {
      uVar1 = (ulonglong)(uint)heap_SmpAllocator_global._24576_4_;
    }
  }
  return (u32)uVar1;
}

