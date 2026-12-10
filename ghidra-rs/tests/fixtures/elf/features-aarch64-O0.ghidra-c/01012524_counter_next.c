
int counter_next(int param_1)

{
  counter_next_calls = counter_next_calls + 1;
  counter_next_total = counter_next_total + param_1 * counter_next_calls;
  return counter_next_total;
}

