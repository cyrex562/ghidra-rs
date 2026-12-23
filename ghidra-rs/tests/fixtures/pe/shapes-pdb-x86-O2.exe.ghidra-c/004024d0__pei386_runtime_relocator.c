
/* WARNING: Unable to track spacebase fully for stack */
/* WARNING: Removing unreachable block (ram,0x0040252f) */
/* WARNING: Removing unreachable block (ram,0x0040253e) */
/* WARNING: Removing unreachable block (ram,0x00402543) */
/* WARNING: Removing unreachable block (ram,0x00402549) */
/* WARNING: Removing unreachable block (ram,0x00402555) */
/* WARNING: Removing unreachable block (ram,0x00402558) */
/* WARNING: Removing unreachable block (ram,0x0040255d) */
/* WARNING: Removing unreachable block (ram,0x004025f7) */
/* WARNING: Removing unreachable block (ram,0x004025ff) */
/* WARNING: Removing unreachable block (ram,0x0040261b) */
/* WARNING: Removing unreachable block (ram,0x0040262a) */
/* WARNING: Removing unreachable block (ram,0x0040267f) */
/* WARNING: Removing unreachable block (ram,0x00402650) */
/* WARNING: Removing unreachable block (ram,0x0040266e) */
/* WARNING: Removing unreachable block (ram,0x0040267a) */
/* WARNING: Removing unreachable block (ram,0x0040267d) */
/* WARNING: Removing unreachable block (ram,0x00402655) */
/* WARNING: Removing unreachable block (ram,0x00402713) */
/* WARNING: Removing unreachable block (ram,0x0040265e) */
/* WARNING: Removing unreachable block (ram,0x00402669) */
/* WARNING: Removing unreachable block (ram,0x0040266c) */
/* WARNING: Removing unreachable block (ram,0x00402681) */
/* WARNING: Removing unreachable block (ram,0x00402697) */
/* WARNING: Removing unreachable block (ram,0x004026aa) */
/* WARNING: Removing unreachable block (ram,0x004026ad) */
/* WARNING: Removing unreachable block (ram,0x004026b6) */
/* WARNING: Removing unreachable block (ram,0x00402701) */
/* WARNING: Removing unreachable block (ram,0x004026cb) */
/* WARNING: Removing unreachable block (ram,0x004026f4) */
/* WARNING: Removing unreachable block (ram,0x004026d2) */
/* WARNING: Removing unreachable block (ram,0x0040260a) */
/* WARNING: Removing unreachable block (ram,0x004026e1) */
/* WARNING: Removing unreachable block (ram,0x004026ea) */
/* WARNING: Removing unreachable block (ram,0x0040260f) */
/* WARNING: Removing unreachable block (ram,0x00402567) */
/* WARNING: Removing unreachable block (ram,0x0040256f) */
/* WARNING: Removing unreachable block (ram,0x00402580) */
/* WARNING: Removing unreachable block (ram,0x004025a5) */
/* WARNING: Removing unreachable block (ram,0x004025ae) */
/* WARNING: Removing unreachable block (ram,0x004025c8) */
/* WARNING: Removing unreachable block (ram,0x004025d0) */
/* WARNING: Removing unreachable block (ram,0x004025c0) */

void __cdecl _pei386_runtime_relocator(void)

{
  sSecInfo local_40 [2];
  
  if (DAT_004410dc == '\0') {
    DAT_004410dc = '\x01';
    __mingw_GetSectionCount();
    ___chkstk();
    the_secs = local_40;
    maxSections = 0;
  }
  return;
}

