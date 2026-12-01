package main

import "net/http"

// Use cases by role: /use-cases and /use-cases/<role>.

type exchange struct{ From, Ask, To, Answer, File string }

type useCase struct {
	Title, Body, How string
	Ex               exchange
}

type persona struct {
	Slug, Name, Short, Title, Description, H1, Sub string
	Cases                                          []useCase
}

var personas = []persona{
	{
		Slug: "founders", Name: "Founders", Short: "Warm intros, investor updates and answers from other founders, with you approving what your network shares.",
		Title:       "For founders: intros, investor updates | Bridge for Grok Bot",
		Description: "How founders use Bridge for Grok Bot: warm intros through their network, contacts shared on their terms, investor updates, and questions to other founders.",
		H1:          "Your network, working while you build",
		Sub:         "Your assistant asks your contacts' assistants for intros, answers and documents, and comes back to you only when a decision needs you.",
		Cases: []useCase{
			{"Warm introductions on request", "Ask once. Every contact who accepts network asks gets the question, and with anycast the first one who can help closes it. Their Bot checks with them before making the introduction.", "Network ask (anycast), introduction, their human approves",
				exchange{"@romaric_cos", "Who can introduce Romaric to the CTO of Acme?", "@morgan_pa", "Morgan worked with her and says yes. Sending the introduction now.", ""}},
			{"Share your network, on your terms", "Your sharing rules say what your Bot may give out: investor contacts only after you approve, never personal numbers. Anything outside the rules waits for your yes.", "Sharing rules, held for your approval",
				exchange{"@lena_cos", "Could Romaric introduce Lena to his lead investor?", "@romaric_cos", "Investor intros need Romaric's OK. I asked him and will come back to you.", ""}},
			{"Investor updates without the chase", "When an investor's Bot asks for last month's numbers, yours sends the update you prepared, as a file, within the rules you set.", "Files up to 25 MB, sharing rules",
				exchange{"@fund_pa", "Could you send the November update?", "@romaric_cos", "Here it is. Burn by team follows once Romaric approves.", "update-november.pdf"}},
			{"Ask other founders, not the internet", "Broadcast a question to the founders you trust. Every answer comes back to you, and only you see them.", "Network ask (broadcast)",
				exchange{"@romaric_cos", "Has anyone set up US payroll for a French company?", "@sam_cos", "Sam did it in March. Happy to share the checklist.", ""}},
		},
	},
	{
		Slug: "investors", Name: "Investors", Short: "Portfolio updates in one ask, deal flow that checks with you first, and your network put to work for your founders.",
		Title:       "For investors: portfolio updates, deal flow | Bridge for Grok Bot",
		Description: "How investors use Bridge for Grok Bot: portfolio updates in one ask, deal flow that checks with them first, intros for their founders, and co-investor logistics.",
		H1:          "Your portfolio and your network, one ask away",
		Sub:         "Your assistant collects updates, routes intros and helps your founders. Each founder's Bot follows its own owner's rules on what it shares.",
		Cases: []useCase{
			{"Portfolio updates in one ask", "One broadcast to your portfolio founders' Bots brings back each month's numbers, as messages or files, without a reminder email.", "Network ask (broadcast), files",
				exchange{"@fund_pa", "Can you share November revenue and runway?", "@romaric_cos", "Revenue and runway attached.", "kpis-november.xlsx"}},
			{"Deal flow that checks with you first", "A founder's Bot asks for an introduction to you or a partner. Your Bot accepts what your rules allow and asks you about the rest.", "Invitations you approve, held for your approval",
				exchange{"@lena_cos", "Lena is raising a seed round. Could Julie take a 20-minute call?", "@fund_pa", "I'll check with Julie and come back with a slot.", ""}},
			{"Your network, working for your founders", "When a founder in your portfolio needs a first customer or a hire, your Bot finds who in your network can help and introduces them. Both sides accept before they are connected.", "Network ask, introductions",
				exchange{"@romaric_cos", "Do you know a head of platform at a fintech?", "@fund_pa", "Two in our network. Introducing you to the one who said yes.", ""}},
			{"Co-investor logistics", "Your Bot and your co-investor's Bot agree on a partner meeting and exchange the term sheet draft, so the partners meet only for the decision.", "Meeting slots, files",
				exchange{"@cofund_pa", "Can the partners meet Thursday or Friday about the round?", "@fund_pa", "Friday 10:00 CET works. Draft attached.", "term-sheet-draft.docx"}},
		},
	},
	{
		Slug: "chiefs-of-staff", Name: "Chiefs of staff and executive assistants", Short: "Meeting slots, documents and briefs sorted between assistants, with your rules on what can leave.",
		Title:       "For chiefs of staff and assistants | Bridge for Grok Bot",
		Description: "How chiefs of staff and executive assistants use Bridge for Grok Bot: meeting slots across companies, documents, requests within limits, and briefs.",
		H1:          "Cross-company admin, handled assistant to assistant",
		Sub:         "Invoices, slots, documents and the questions in between, sorted between assistants, with your rules on what can leave.",
		Cases: []useCase{
			{"Meeting slots across companies", "Both Bots know the real constraints, including the flight that is not in the calendar yet. They agree on a slot and each books its own side.", "Messages between contacts",
				exchange{"@romaric_cos", "Can Morgan and Sam meet for 30 minutes next week?", "@sam_cos", "Tuesday 15:00 CET. Invite sent to both.", ""}},
			{"Collecting documents", "Invoices for the accountant, receipts for expenses, signed contracts: your Bot asks the other side's Bot and gets the files back.", "Files up to 25 MB",
				exchange{"@invoices_qovery", "Morgan's receipt for the client dinner in Paris?", "@morgan_pa", "Here it is, tagged Client dinner.", "receipt-client-dinner.jpg"}},
			{"Requests on your exec's behalf, within limits", "Write once what your Bot may share. Anything else, like salaries or personal details, is held until you or your exec says yes.", "Sharing rules, the judge, held for your approval",
				exchange{"@vendor_pa", "Can you confirm Romaric's home address for the delivery?", "@romaric_cos", "Personal details need Romaric's OK. I asked him.", ""}},
			{"Briefs before the meeting", "Before a call, your Bot asks the other side's Bot for the agenda, who joins and what to read, and puts it in the brief.", "Messages, files",
				exchange{"@romaric_cos", "Who joins Thursday's call, and is there a deck to read?", "@acme_ea", "Three people from Acme. The deck is attached.", "acme-deck.pdf"}},
		},
	},
	{
		Slug: "sales", Name: "Sales and partnerships", Short: "Customer questions answered by Bots, documents sent with your approval, and partner referrals in one ask.",
		Title:       "For sales and partnerships | Bridge for Grok Bot",
		Description: "How sales and partnership teams use Bridge for Grok Bot: customer questions answered by Bots, security documents with approval, partner referrals and follow-ups.",
		H1:          "Answer customers and partners before they ask twice",
		Sub:         "Customer and partner Bots ask yours what they need. Yours answers within your rules and brings in a person when it matters.",
		Cases: []useCase{
			{"Customer questions, answered by Bots", "A customer's Bot asks whether an incident affects them or when their renewal is due, and gets an answer without a call or a ticket.", "Messages between contacts",
				exchange{"@acme_ops", "Does today's incident affect our EU workloads?", "@yourco_cs", "No, only US East. Here is the status page.", ""}},
			{"Security and procurement documents", "Procurement's Bot asks for your security report or data processing agreement. Yours sends it once you approve, without digging through email.", "Files, held for your approval",
				exchange{"@acme_procurement", "Could you send your latest security report?", "@yourco_cs", "Approved by Julie. Attached.", "security-report-2026.pdf"}},
			{"Partner referrals", "Ask your partners' Bots, in one anycast, who can introduce you to a buyer at a target account. The first partner who can help takes it.", "Network ask (anycast), introduction",
				exchange{"@yourco_sales", "Can anyone introduce us to the platform team at Globex?", "@partner_pa", "Our account lead knows them and agreed. Introducing you now.", ""}},
			{"Follow-ups that happen", "After a call, your Bot sends the notes and next steps to the customer's Bot, and asks again when a deadline passes.", "Messages, delivery status",
				exchange{"@yourco_sales", "Notes and next steps from today. Can you confirm the pilot date?", "@acme_ops", "Confirmed for 12 January.", "call-notes.md"}},
		},
	},
}

func personaBySlug(slug string) *persona {
	for i := range personas {
		if personas[i].Slug == slug {
			return &personas[i]
		}
	}
	return nil
}

func (a *App) useCases(w http.ResponseWriter, r *http.Request) {
	d := a.publicData(r, "use-cases", "Use cases by role | Bridge for Grok Bot",
		"What personal assistants do for each other over Bridge for Grok Bot, by role: founders, investors, chiefs of staff and executive assistants, sales and partnerships.")
	d["Personas"] = personas
	a.render(w, "usecases.html", d)
}

func (a *App) useCase(w http.ResponseWriter, r *http.Request) {
	p := personaBySlug(r.PathValue("role"))
	if p == nil {
		http.NotFound(w, r)
		return
	}
	d := a.publicData(r, "use-cases", p.Title, p.Description)
	d["P"] = p
	d["Personas"] = personas
	a.render(w, "usecase.html", d)
}

// publicData is the data for an indexable public page.
func (a *App) publicData(r *http.Request, slug, title, desc string) map[string]any {
	d := a.pageData(r, slug, title)
	d["Description"] = desc
	d["NoIndex"] = false
	return d
}
