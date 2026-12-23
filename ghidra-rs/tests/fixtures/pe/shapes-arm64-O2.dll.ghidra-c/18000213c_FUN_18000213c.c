
/* WARNING: Removing unreachable block (ram,0x0001800021b8) */
/* WARNING: Removing unreachable block (ram,0x0001800021c0) */
/* WARNING: Removing unreachable block (ram,0x0001800021c8) */
/* WARNING: Removing unreachable block (ram,0x0001800021d0) */
/* WARNING: Removing unreachable block (ram,0x0001800021dc) */
/* WARNING: Removing unreachable block (ram,0x0001800021e0) */
/* WARNING: Removing unreachable block (ram,0x0001800021e8) */
/* WARNING: Removing unreachable block (ram,0x00018000229c) */
/* WARNING: Removing unreachable block (ram,0x0001800023d0) */
/* WARNING: Removing unreachable block (ram,0x0001800022a8) */
/* WARNING: Removing unreachable block (ram,0x0001800022b4) */
/* WARNING: Removing unreachable block (ram,0x0001800022ec) */
/* WARNING: Removing unreachable block (ram,0x000180002300) */
/* WARNING: Removing unreachable block (ram,0x000180002340) */
/* WARNING: Removing unreachable block (ram,0x00018000236c) */
/* WARNING: Removing unreachable block (ram,0x000180002378) */
/* WARNING: Removing unreachable block (ram,0x000180002348) */
/* WARNING: Removing unreachable block (ram,0x000180002350) */
/* WARNING: Removing unreachable block (ram,0x000180002320) */
/* WARNING: Removing unreachable block (ram,0x000180002358) */
/* WARNING: Removing unreachable block (ram,0x000180002328) */
/* WARNING: Removing unreachable block (ram,0x0001800023c0) */
/* WARNING: Removing unreachable block (ram,0x000180002330) */
/* WARNING: Removing unreachable block (ram,0x000180002364) */
/* WARNING: Removing unreachable block (ram,0x00018000237c) */
/* WARNING: Removing unreachable block (ram,0x000180002390) */
/* WARNING: Removing unreachable block (ram,0x0001800023a0) */
/* WARNING: Removing unreachable block (ram,0x0001800023ac) */
/* WARNING: Removing unreachable block (ram,0x0001800022cc) */
/* WARNING: Removing unreachable block (ram,0x0001800021f0) */
/* WARNING: Removing unreachable block (ram,0x0001800021f8) */
/* WARNING: Removing unreachable block (ram,0x000180002200) */
/* WARNING: Removing unreachable block (ram,0x000180002228) */
/* WARNING: Removing unreachable block (ram,0x000180002234) */
/* WARNING: Removing unreachable block (ram,0x00018000225c) */
/* WARNING: Removing unreachable block (ram,0x000180002264) */
/* WARNING: Removing unreachable block (ram,0x00018000224c) */

void FUN_18000213c(undefined8 param_1,undefined8 param_2,ulonglong param_3,longlong param_4,
                  longlong param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  longlong extraout_x15;
  undefined1 auStack_60 [16];
  
  if ((DAT_18002f0e8 & 1) == 0) {
    DAT_18002f0e8 = 1;
    FUN_180024888();
    FUN_1800047e4();
    DAT_180030158 = auStack_60 + extraout_x15 * -0x10;
    DAT_180030150 = 0;
  }
  return;
}

