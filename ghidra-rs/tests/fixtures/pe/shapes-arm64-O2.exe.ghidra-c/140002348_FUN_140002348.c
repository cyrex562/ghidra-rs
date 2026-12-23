
/* WARNING: Removing unreachable block (ram,0x0001400023c4) */
/* WARNING: Removing unreachable block (ram,0x0001400023cc) */
/* WARNING: Removing unreachable block (ram,0x0001400023d4) */
/* WARNING: Removing unreachable block (ram,0x0001400023dc) */
/* WARNING: Removing unreachable block (ram,0x0001400023e8) */
/* WARNING: Removing unreachable block (ram,0x0001400023ec) */
/* WARNING: Removing unreachable block (ram,0x0001400023f4) */
/* WARNING: Removing unreachable block (ram,0x0001400024a8) */
/* WARNING: Removing unreachable block (ram,0x0001400025dc) */
/* WARNING: Removing unreachable block (ram,0x0001400024b4) */
/* WARNING: Removing unreachable block (ram,0x0001400024c0) */
/* WARNING: Removing unreachable block (ram,0x0001400024f8) */
/* WARNING: Removing unreachable block (ram,0x00014000250c) */
/* WARNING: Removing unreachable block (ram,0x00014000254c) */
/* WARNING: Removing unreachable block (ram,0x000140002578) */
/* WARNING: Removing unreachable block (ram,0x000140002584) */
/* WARNING: Removing unreachable block (ram,0x000140002554) */
/* WARNING: Removing unreachable block (ram,0x00014000255c) */
/* WARNING: Removing unreachable block (ram,0x00014000252c) */
/* WARNING: Removing unreachable block (ram,0x000140002564) */
/* WARNING: Removing unreachable block (ram,0x000140002534) */
/* WARNING: Removing unreachable block (ram,0x0001400025cc) */
/* WARNING: Removing unreachable block (ram,0x00014000253c) */
/* WARNING: Removing unreachable block (ram,0x000140002570) */
/* WARNING: Removing unreachable block (ram,0x000140002588) */
/* WARNING: Removing unreachable block (ram,0x00014000259c) */
/* WARNING: Removing unreachable block (ram,0x0001400025ac) */
/* WARNING: Removing unreachable block (ram,0x0001400025b8) */
/* WARNING: Removing unreachable block (ram,0x0001400024d8) */
/* WARNING: Removing unreachable block (ram,0x0001400023fc) */
/* WARNING: Removing unreachable block (ram,0x000140002404) */
/* WARNING: Removing unreachable block (ram,0x00014000240c) */
/* WARNING: Removing unreachable block (ram,0x000140002434) */
/* WARNING: Removing unreachable block (ram,0x000140002440) */
/* WARNING: Removing unreachable block (ram,0x000140002468) */
/* WARNING: Removing unreachable block (ram,0x000140002470) */
/* WARNING: Removing unreachable block (ram,0x000140002458) */

void FUN_140002348(undefined8 param_1,undefined8 param_2,ulonglong param_3,longlong param_4,
                  longlong param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  longlong extraout_x15;
  undefined1 auStack_60 [16];
  
  if ((DAT_14002f114 & 1) == 0) {
    DAT_14002f114 = 1;
    FUN_140024a98();
    FUN_1400049f4();
    DAT_140030170 = auStack_60 + extraout_x15 * -0x10;
    DAT_140030164 = 0;
  }
  return;
}

