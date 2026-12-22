export interface Order {
  id: string;
  customer: string;
  totalCents: number;
  currency: "USD" | "EUR";
  createdAt: Date;
  status: "paid" | "refunded" | "pending";
}

export function filterOrders(orders: Order[], status?: Order["status"]): Order[] {
  return status ? orders.filter((o) => o.status === status) : orders;
}
