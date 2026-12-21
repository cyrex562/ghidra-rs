
/* WARNING: Unable to track spacebase fully for stack */
/* WARNING: Removing unreachable block (ram,0x1000225f) */
/* WARNING: Removing unreachable block (ram,0x1000226e) */
/* WARNING: Removing unreachable block (ram,0x10002273) */
/* WARNING: Removing unreachable block (ram,0x10002279) */
/* WARNING: Removing unreachable block (ram,0x10002285) */
/* WARNING: Removing unreachable block (ram,0x10002288) */
/* WARNING: Removing unreachable block (ram,0x1000228d) */
/* WARNING: Removing unreachable block (ram,0x10002327) */
/* WARNING: Removing unreachable block (ram,0x1000232f) */
/* WARNING: Removing unreachable block (ram,0x1000234b) */
/* WARNING: Removing unreachable block (ram,0x1000235a) */
/* WARNING: Removing unreachable block (ram,0x100023af) */
/* WARNING: Removing unreachable block (ram,0x10002380) */
/* WARNING: Removing unreachable block (ram,0x1000239e) */
/* WARNING: Removing unreachable block (ram,0x100023aa) */
/* WARNING: Removing unreachable block (ram,0x100023ad) */
/* WARNING: Removing unreachable block (ram,0x10002385) */
/* WARNING: Removing unreachable block (ram,0x10002443) */
/* WARNING: Removing unreachable block (ram,0x1000238e) */
/* WARNING: Removing unreachable block (ram,0x10002399) */
/* WARNING: Removing unreachable block (ram,0x1000239c) */
/* WARNING: Removing unreachable block (ram,0x100023b1) */
/* WARNING: Removing unreachable block (ram,0x100023c7) */
/* WARNING: Removing unreachable block (ram,0x100023da) */
/* WARNING: Removing unreachable block (ram,0x100023dd) */
/* WARNING: Removing unreachable block (ram,0x100023e6) */
/* WARNING: Removing unreachable block (ram,0x10002431) */
/* WARNING: Removing unreachable block (ram,0x100023fb) */
/* WARNING: Removing unreachable block (ram,0x10002424) */
/* WARNING: Removing unreachable block (ram,0x10002402) */
/* WARNING: Removing unreachable block (ram,0x1000233a) */
/* WARNING: Removing unreachable block (ram,0x10002411) */
/* WARNING: Removing unreachable block (ram,0x1000241a) */
/* WARNING: Removing unreachable block (ram,0x1000233f) */
/* WARNING: Removing unreachable block (ram,0x10002297) */
/* WARNING: Removing unreachable block (ram,0x1000229f) */
/* WARNING: Removing unreachable block (ram,0x100022b0) */
/* WARNING: Removing unreachable block (ram,0x100022d5) */
/* WARNING: Removing unreachable block (ram,0x100022de) */
/* WARNING: Removing unreachable block (ram,0x100022f8) */
/* WARNING: Removing unreachable block (ram,0x10002300) */
/* WARNING: Removing unreachable block (ram,0x100022f0) */

void FUN_10002200(void)

{
  undefined1 auStack_c0 [128];
  undefined1 in_stack_ffffffc0;
  
  if (DAT_100400bc == '\0') {
    DAT_100400bc = '\x01';
    FUN_10035d20();
    FUN_10003590(in_stack_ffffffc0);
    DAT_1004110c = auStack_c0 + 0x80;
    DAT_10041108 = 0;
  }
  return;
}

