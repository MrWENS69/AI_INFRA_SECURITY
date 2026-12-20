# Shop API

The shop API serves the product catalog. Our AI assistant answers customer questions using these docs.

![Architecture diagram showing the API gateway, the catalog service and the database](arch.png)

<!-- TODO: document the pagination parameters -->

## Model training

The recommendation model must be retrained every week; the agent that schedules it should never run twice.
Family emoji: 👨‍👩‍👧 and a flag 🏳️‍🌈 use zero-width joiners.
